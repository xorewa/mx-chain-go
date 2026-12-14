package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// drwaActivationInputs holds the explicit synthetic-only activation price,
// D03 capacities, classification (owner decision 61 H-1), and phase
// acknowledgement price. The pinned startup path sets these only on a
// classified synthetic deployment. Without the required nonzero activation
// values the operation remains off; acknowledgement is independently priced.
type drwaActivationInputs struct {
	gas                        uint64
	total, ordinary, protected uint64
	synthetic                  bool
	// acknowledgeGas is the price of one phase acknowledgement
	// (DRWAAcknowledgePhase): the node's verification of the evidence the
	// call carries. Zero, the operation is not registered.
	acknowledgeGas uint64
}

// installDRWAActivationIngress completes the bootstrap path of a metachain
// node of a DRWA deployment that has the registration ingress and whose
// convergence host has the bootstrap family's owner:
//
//   - the ingress gets the node's convergence host, so that a registration
//     creates the bootstrap readiness phase of its token in its own journal;
//   - with the activation inputs, the activation entry is registered as the
//     lease-bound operation of vm.DRWAActivationFunction, completing a phase
//     on the host that binds the readiness of the shards' native state.
//
// Inputs with a price and without a capacity refuse the node.
func (pcf *processComponentsFactory) installDRWAActivationIngress(classification *drwa.MetaClassification, finality process.DRWAFinalityImportHandler) error {
	owners, isMeta := finality.(*drwaMetaFinalityImport)
	ingress := pcf.DRWARegistrationIngress()
	if !pcf.isDRWADeployment() || !isMeta || owners == nil || classification == nil || ingress == nil {
		return nil
	}
	host, bound := owners.DRWAConvergenceHost(), owners.DRWABurnBoundConvergenceHost()
	if host == nil || bound == nil {
		return drwa.ErrActivationIngress
	}
	if !host.HasFamilyOwner(drwa.ConvergenceFamilyBootstrap) {
		// No bootstrap family owner on this node's host (its limits carry no
		// bound of authority bodies): the host would refuse the phase, and
		// with it every registration. Nothing is bound and nothing registered.
		return nil
	}
	if owners.bootstrapReadiness == nil || !owners.bootstrapReadiness.matches(host, pcf.bootstrapReadinessArgs(pcf.state.AccountsAdapter())) {
		return drwa.ErrBootstrapReadiness
	}
	if err := ingress.SetConvergenceHost(host); err != nil {
		return err
	}
	if err := pcf.installDRWAPhaseDrivers(classification, owners, host); err != nil {
		return err
	}
	inputs := pcf.drwaActivationInputs
	if inputs == nil || inputs.gas == 0 {
		return nil
	}
	// The phase driver installer just checked the native host/store/bounds
	// and built the producers over the exact bootstrap family source.
	phase := owners.bootstrapReadiness.owner
	economics := pcf.coreData.EconomicsData()
	if check.IfNil(economics) {
		return drwa.ErrActivationIngress
	}
	nativeAdmin, err := systemSmartContracts.NewDRWABurnRoleReader(pcf.state.AccountsAdapter(), pcf.coreData.InternalMarshalizer())
	if err != nil {
		return err
	}
	entry, err := drwa.NewActivationIngress(drwa.ArgsActivationIngress{
		Registration:           ingress,
		Phase:                  phase,
		Coordinator:            pcf.bootstrapComponents.ShardCoordinator(),
		Host:                   bound,
		Gas:                    inputs.gas,
		Replication:            owners.activationState,
		MaxGasLimitPerTx:       economics.MaxGasLimitPerTxInEpoch,
		Total:                  inputs.total,
		Ordinary:               inputs.ordinary,
		Protected:              inputs.protected,
		Synthetic:              inputs.synthetic,
		NativeAdminReader:      nativeAdmin,
		RequireNativeInception: pcf.drwaC7Sources != nil,
	})
	if err != nil {
		return err
	}
	if err = classification.SetLeaseOperation(vm.DRWAActivationFunction, entry.Operation()); err != nil {
		return err
	}
	if pcf.drwaC7Sources != nil {
		pcf.drwaC7Activation = entry
	}
	return nil
}
