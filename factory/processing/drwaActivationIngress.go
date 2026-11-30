package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// drwaActivationInputs holds the values of the activation entry that no
// approved document and no configuration fixes yet: the price of an
// activation, the capacities of a token's active governed-action set (D03),
// and the explicit classification of the node's configuration as a synthetic
// qualification configuration (owner decision 61, H-1). It is the switch of
// the entry: no product code sets it, so on a built node the activation
// function is refused before any lease; a test sets it. It also holds the
// price of a phase acknowledgement, without which that driver operation is
// not registered.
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
	limits := pcf.drwaInitialProgrammeStartup.Limits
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
	// The same phase definition the host's family owner uses: it reads state
	// only, so a second instance over the same store is the same source.
	phase, err := drwa.NewBootstrapReadinessOrigin(drwa.ArgsBootstrapReadinessOrigin{
		Accounts:    pcf.state.AccountsAdapter(),
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: limits.RecordBytes,
		FieldBytes:  limits.FieldBytes,
		RoleBytes:   limits.RoleBytes,
		MaxMembers:  limits.Members,
		Shards:      pcf.bootstrapComponents.ShardCoordinator().NumberOfShards(),
	})
	if err != nil {
		return err
	}
	economics := pcf.coreData.EconomicsData()
	if check.IfNil(economics) {
		return drwa.ErrActivationIngress
	}
	entry, err := drwa.NewActivationIngress(drwa.ArgsActivationIngress{
		Registration:     ingress,
		Phase:            phase,
		Host:             bound,
		Gas:              inputs.gas,
		Replication:      owners.activationState,
		MaxGasLimitPerTx: economics.MaxGasLimitPerTxInEpoch,
		Total:            inputs.total,
		Ordinary:         inputs.ordinary,
		Protected:        inputs.protected,
		Synthetic:        inputs.synthetic,
	})
	if err != nil {
		return err
	}
	return classification.SetLeaseOperation(vm.DRWAActivationFunction, entry.Operation())
}
