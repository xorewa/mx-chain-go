package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// installDRWAPhaseDrivers constructs, on a metachain node whose convergence
// host has the bootstrap family's owner, the producers of the bootstrap-state
// and activation-state calls, the presenter of phase acknowledgements and
// their driver operations, and registers them in the node's dispatch
// (SP2-38): the driver functions beside the registration's own (the phase
// acknowledgement only with its price, which no product code sets), and the
// readers of the callbacks of the two calls. The lifecycle seal's callbacks
// and redrive are registered by the setup half's drivers, which run the
// setup flow the seal belongs to. A node
// without the registration's metachain half, its readiness owner or its
// funding owner gets none: the functions are then answered by the contract as
// any unknown function, and nothing is replicated or credited.
func (pcf *processComponentsFactory) installDRWAPhaseDrivers(classification *drwa.MetaClassification, owners *drwaMetaFinalityImport,
	host *drwa.ConvergenceHost) error {
	if owners.funding == nil || owners.registrationEffects == nil || owners.burnReadiness == nil {
		return nil
	}
	limits := pcf.drwaInitialProgrammeStartup.Limits
	shards := pcf.bootstrapComponents.ShardCoordinator().NumberOfShards()
	// The same phase definition the host's family owner uses: it reads state
	// only, so another instance over the same store is the same source.
	phase, err := drwa.NewBootstrapReadinessOrigin(drwa.ArgsBootstrapReadinessOrigin{
		Accounts:    pcf.state.AccountsAdapter(),
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: limits.RecordBytes,
		FieldBytes:  limits.FieldBytes,
		RoleBytes:   limits.RoleBytes,
		MaxMembers:  limits.Members,
		Shards:      shards,
	})
	if err != nil {
		return err
	}
	bootstrap, err := drwa.NewBootstrapStateOrigin(drwa.ArgsBootstrapStateOrigin{
		Phase:     phase,
		Funding:   owners.funding,
		Members:   owners.registrationEffects,
		Readiness: owners.burnReadiness,
	})
	if err != nil {
		return err
	}
	presenter, err := drwa.NewPhaseAcknowledgements(drwa.ArgsPhaseAcknowledgements{
		Accounts:    pcf.state.AccountsAdapter(),
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: limits.RecordBytes,
		Shards:      shards,
		Host:        host,
	})
	if err != nil {
		return err
	}
	if err = presenter.SetPhase(drwa.ConvergenceFamilyBootstrap, drwa.BootstrapReadinessPhase, phase, bootstrap); err != nil {
		return err
	}
	activation, err := drwa.NewActivationStateOrigin(phase, owners.funding)
	if err != nil {
		return err
	}
	// The metachain retains the dependency materials its two replications
	// send, charged to the node's retained-record budget (the limits the
	// programme-authority installation charges against).
	// They come from the factory's one accessor, which on the start that
	// creates the genesis compares them with the limits the genesis
	// committed (SP2-29 item 7 A); on a persisted restart it hands on the
	// startup record's limits without a comparison with state (open with
	// the owner).
	retained, err := pcf.drwaBudgetLimits(pcf.state.AccountsAdapter())
	if err != nil {
		return err
	}
	if err = bootstrap.SetDependencyLimits(retained); err != nil {
		return err
	}
	if err = activation.SetDependencyLimits(retained); err != nil {
		return err
	}
	owners.bootstrapState, owners.activationState = bootstrap, activation
	drivers, err := drwa.NewPhaseDrivers(bootstrap, presenter)
	if err != nil {
		return err
	}
	if err = drivers.SetActivation(activation); err != nil {
		return err
	}
	// The node's header-time source, the same the programme-authority
	// installation reads: a driver operation is refused in a block for which
	// it issues no context. On a node without one the drivers have none and
	// refuse every operation.
	if !check.IfNil(pcf.drwaMetaHeaderTime.source) {
		if err = drivers.SetHeaderTimeSource(pcf.drwaMetaHeaderTime.source); err != nil {
			return err
		}
	}
	// The phase acknowledgement makes the node verify evidence: it is
	// registered only with a price, and no product code gives one.
	if inputs := pcf.drwaActivationInputs; inputs != nil && inputs.acknowledgeGas != 0 {
		if err = drivers.SetAcknowledgePrice(inputs.acknowledgeGas); err != nil {
			return err
		}
	}
	for _, function := range drwa.PhaseDriverFunctionNames() {
		if function == drwa.PhaseAcknowledgeFunctionName && !drivers.AcknowledgesPhases() {
			continue
		}
		if err = classification.SetDriverOperation(function, drivers.Drive); err != nil {
			return err
		}
	}
	err = classification.SetCarrierOutcome(drwa.BootstrapStateFunctionName, func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := bootstrap.Outcome(input)
		return result.Completion, outcomeErr
	})
	if err != nil {
		return err
	}
	err = classification.SetCarrierOutcome(drwa.ActivationStateFunctionName, func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := activation.Outcome(input)
		return result.Completion, outcomeErr
	})
	if err != nil {
		return err
	}
	owners.phaseAcknowledgements = presenter
	return nil
}
