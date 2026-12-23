package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// phaseDriverConstruction allows each construction boundary to receive an
// invalid collaborator in a test. The production defaults pass every argument
// unchanged to the existing DRWA constructors and setters.
type phaseDriverConstruction struct {
	phaseSource      func(drwa.PhaseTransitionSource) drwa.PhaseTransitionSource
	activationPhase  func(*drwa.BootstrapReadinessOrigin) *drwa.BootstrapReadinessOrigin
	activationLimits func(drwa.RegistrationResourceLimits) drwa.RegistrationResourceLimits
	driverBootstrap  func(*drwa.BootstrapStateOrigin) *drwa.BootstrapStateOrigin
	driverActivation func(*drwa.ActivationStateOrigin) *drwa.ActivationStateOrigin
	acknowledgePrice func(uint64) uint64
}

func constructionIdentity[T any](value T) T { return value }

func concretePhaseDriverConstruction() phaseDriverConstruction {
	return phaseDriverConstruction{
		phaseSource:      constructionIdentity[drwa.PhaseTransitionSource],
		activationPhase:  constructionIdentity[*drwa.BootstrapReadinessOrigin],
		activationLimits: constructionIdentity[drwa.RegistrationResourceLimits],
		driverBootstrap:  constructionIdentity[*drwa.BootstrapStateOrigin],
		driverActivation: constructionIdentity[*drwa.ActivationStateOrigin],
		acknowledgePrice: constructionIdentity[uint64],
	}
}

// installDRWAPhaseDrivers constructs, on a metachain node whose convergence
// host has the bootstrap family's owner, the producers of the bootstrap-state
// and activation-state calls, the presenter of phase acknowledgements and
// their driver operations, and registers them in the node's dispatch
// (SP2-38): the driver functions beside the registration's own (the phase
// acknowledgement only with its explicit synthetic price), and the
// readers of the callbacks of the two calls. The lifecycle seal's callbacks
// and redrive are registered by the setup half's drivers, which run the
// setup flow the seal belongs to. A node
// without the registration's metachain half, its readiness owner or its
// funding owner gets none: the functions are then answered by the contract as
// any unknown function, and nothing is replicated or credited.
func (pcf *processComponentsFactory) installDRWAPhaseDrivers(classification *drwa.MetaClassification, owners *drwaMetaFinalityImport,
	host *drwa.ConvergenceHost, construction ...phaseDriverConstruction) error {
	if owners.funding == nil || owners.registrationEffects == nil || owners.burnReadiness == nil {
		return nil
	}
	build := concretePhaseDriverConstruction()
	if len(construction) != 0 {
		build = construction[0]
	}
	// Reuse the exact source installed on the original finality owner's host.
	// A different host, store or configured bounds cannot acquire its phase.
	binding := owners.bootstrapReadiness
	if binding == nil || !binding.matches(owners.convergence, pcf.bootstrapReadinessArgs(pcf.state.AccountsAdapter())) ||
		(host != nil && host != owners.convergence) {
		return drwa.ErrBootstrapState
	}
	actual := binding.args
	phase := binding.owner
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
		Accounts:    actual.Accounts,
		Marshaller:  actual.Marshaller,
		Hasher:      actual.Hasher,
		RecordBytes: actual.RecordBytes,
		Shards:      actual.Shards,
		Host:        host,
	})
	if err != nil {
		return err
	}
	if err = presenter.SetPhase(drwa.ConvergenceFamilyBootstrap, drwa.BootstrapReadinessPhase, build.phaseSource(phase), bootstrap); err != nil {
		return err
	}
	// Use each family's native head on this installed host. Missing or stale
	// heads refuse before the first consumer can credit a shard.
	for _, family := range []struct {
		name   string
		phases []string
	}{
		{drwa.ConvergenceFamilyCEB, []string{"CLOSURE_ACK", "DRWAQuiescenceAck", "ADMIN_QUIESCENCE_ACK", "PREPARED_ACK"}},
		{drwa.ConvergenceFamilyContinuation, []string{"cancellation-fence", "CLOSURE_ACK", "DRWAQuiescenceAck", "CURRENT_ACK"}},
		{drwa.ConvergenceFamilyRecoveryCEB, []string{"PREPARED_ACK", "CURRENT_ACK"}},
		{drwa.ConvergenceFamilyRebindFence, []string{"FENCE_ACTIVATION_ACK", "FENCE_CLEAR_ACK"}},
		{drwa.ConvergenceFamilyRoot, []string{"ROOT_FENCE_ACK", "ROOT_TARGET_READY_ACK", "ROOT_CURRENT_ACK", "ROOT_FENCE_CLEAR_ACK"}},
		{drwa.ConvergenceFamilyRetirement, []string{"TERMINAL_ATTESTATION"}},
	} {
		for _, phaseName := range family.phases {
			source, sourceErr := host.NativePhaseSource(family.name, phaseName)
			if sourceErr != nil {
				return sourceErr
			}
			if err = presenter.SetPhase(family.name, phaseName, source, nil); err != nil {
				return err
			}
		}
	}
	activation, err := drwa.NewActivationStateOrigin(build.activationPhase(phase), owners.funding)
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
	if err = activation.SetDependencyLimits(build.activationLimits(retained)); err != nil {
		return err
	}
	drivers, err := drwa.NewPhaseDrivers(build.driverBootstrap(bootstrap), presenter)
	if err != nil {
		return err
	}
	if err = drivers.SetActivation(build.driverActivation(activation)); err != nil {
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
	// registered only with its explicit nonzero price.
	if inputs := pcf.drwaActivationInputs; inputs != nil && inputs.acknowledgeGas != 0 {
		if err = drivers.SetAcknowledgePrice(build.acknowledgePrice(inputs.acknowledgeGas)); err != nil {
			return err
		}
	}
	err = classification.SetPhaseDriverOperations(drivers, func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := bootstrap.Outcome(input)
		return result.Completion, outcomeErr
	}, func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, outcomeErr := activation.Outcome(input)
		return result.Completion, outcomeErr
	})
	if err != nil {
		return err
	}
	owners.bootstrapState, owners.activationState, owners.phaseAcknowledgements = bootstrap, activation, presenter
	return nil
}
