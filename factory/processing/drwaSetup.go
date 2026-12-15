package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// installDRWASetupShard creates the setup owner of an execution shard on a
// DRWA deployment (SP2-38): the protected call by which the metachain asks
// the shard for its setup readiness and its setup quiescence is added to the
// processing built-in container only. The owner creates a token's open-effect
// accumulator with the shard's setup initialization, and is the source by
// which the node's lifecycle seal learns of the shard's own setup readiness.
//
// The native direct-holder owner attaches this accumulator as the shard's
// quiescence source only when its admitted remote value source and funding
// inputs are installed. Until then the shard gives no quiescence (owner
// decision entries 69 and 74, decision 2: "A for now").
//
// The width bound of an amount in the shard's supply and position records has
// no configured value yet; the record bound itself is used, which admits every
// amount a record can hold. Setup initialization writes zero amounts only.
func (pcf *processComponentsFactory) installDRWASetupShard(
	accounts state.AccountsAdapter,
	builtIns vmcommon.BuiltInFunctionContainer,
	seal *drwa.LifecycleSeal,
) error {
	if seal == nil {
		return drwa.ErrSetupShard
	}
	dependencies := seal.Dependencies()
	limits := pcf.drwaInitialProgrammeStartup.Limits
	effects, err := drwa.NewOpenEffects(drwa.ArgsOpenEffects{
		Accounts:    accounts,
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: limits.RecordBytes,
	})
	if err != nil {
		return err
	}
	setup, err := drwa.NewSetupShard(drwa.ArgsSetupShard{
		Accounts:     accounts,
		Marshaller:   pcf.coreData.InternalMarshalizer(),
		Hasher:       pcf.coreData.Hasher(),
		Coordinator:  pcf.bootstrapComponents.ShardCoordinator(),
		RecordBytes:  limits.RecordBytes,
		AmountBytes:  limits.RecordBytes,
		Dependencies: dependencies,
		Effects:      effects,
	})
	if err != nil {
		return err
	}
	if err = pcf.bindDRWAC7Shard(setup, accounts); err != nil {
		return err
	}
	err = builtIns.Add(drwa.SetupPhaseFunctionName, setup.Function())
	if err != nil {
		return err
	}
	// The seal's gate of protected admin legs admits a setup effect on this
	// shard only after the shard's own setup readiness (Part A 4.1: "A shard
	// accepts a setup effect only after its own local setup-readiness state
	// is canonical"); the setup owner is what tells it.
	err = seal.SetSetupReadiness(setup)
	if err != nil {
		return err
	}
	// F07 uses the same local dependency gate, setup readiness owner and
	// native account adapter. The classified synthetic original reservation
	// remains separate from writer admission; never substitute missing
	// authority/profile/plane producers. The fence reader
	// demands explicit current native recovery/requalification records.
	var authorityMaterialLimits *drwa.InitialProgrammeLimits
	if _, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); classified {
		authorityMaterialLimits = limits.Clone()
	}
	admission, err := drwa.NewHolderDecisionAdmission(drwa.ArgsHolderDecisionAdmission{
		Accounts:                accounts,
		Marshaller:              pcf.coreData.InternalMarshalizer(),
		Hasher:                  pcf.coreData.Hasher(),
		Coordinator:             pcf.bootstrapComponents.ShardCoordinator(),
		RecordBytes:             limits.RecordBytes,
		Dependencies:            dependencies,
		Setup:                   setup,
		AuthorityMaterialLimits: authorityMaterialLimits,
	})
	if err != nil {
		return err
	}
	if err = admission.SetFence(dependencies); err != nil {
		return err
	}
	if err = admission.SetRequalification(dependencies); err != nil {
		return err
	}
	pcf.drwaSetupShard = setup
	pcf.drwaHolderDecisionAdmission = admission

	return nil
}

// bindDRWASetupShardTime gives the shard's setup owner the node's one time
// source, the block-chain hook of the processing VM factory, once that hook
// exists. On a node without the owner nothing is done.
func (pcf *processComponentsFactory) bindDRWASetupShardTime(hook process.BlockChainHookWithAccountsAdapter, accounts state.AccountsAdapter) error {
	if pcf.drwaSetupShard == nil {
		return nil
	}
	headers, err := drwaHeaderTimeSource(hook, accounts)
	if err != nil {
		return err
	}

	if err = pcf.drwaSetupShard.SetHeaderTimeSource(headers); err != nil {
		return err
	}
	if err = pcf.drwaHolderDecisionAdmission.SetHeaderTimeSource(headers); err != nil {
		return err
	}
	pcf.drwaShardHeaderTime.source = headers
	return nil
}

// installDRWASetupOperations registers the setup seal and the open as
// lease-bound operations of a metachain node (SP2-38), and the setup half's
// driver operations, the readers of its two carriers' callbacks (the setup
// phase call and the lifecycle seal) and the setup phases of the node's
// presenter of acknowledgements, only on a node that
// has the registration ingress, and with that ingress's bounds. The metachain's own
// open-effect accumulator, which the node's effect owners maintain, is the
// source of the metachain's part of the quiescence.
//
// The classified setup binds the actual native admin and registered
// emergency owners if present. OPEN remains refused until their genuine
// current state, the complete native effect inventory and the current
// root/recovery fence owner's proof exist (owner decisions 72 and 186).
// No missing owner or absent retained state is interpreted as clearance.
func (pcf *processComponentsFactory) installDRWASetupOperations(classification *drwa.MetaClassification, finality process.DRWAFinalityImportHandler) error {
	owners, isMeta := finality.(*drwaMetaFinalityImport)
	ingress := pcf.DRWARegistrationIngress()
	if !pcf.isDRWADeployment() || !isMeta || owners == nil || classification == nil || ingress == nil {
		return nil
	}
	limits := pcf.drwaInitialProgrammeStartup.Limits
	origin, err := drwa.NewSetupOrigin(drwa.ArgsSetupOrigin{
		Seal:        owners.lifecycleSeal,
		Funding:     owners.funding,
		Host:        owners.convergence,
		AmountBytes: limits.RecordBytes,
	})
	if err != nil {
		return err
	}
	// The genuine native administrative origin already retains its complete
	// registration/ACK/funding history. Bind this exact owner now; missing
	// independent value or emergency origins still prevent OPEN.
	var adminHistory *drwa.AdminEffects
	if inputs := pcf.drwaActivationInputs; inputs != nil && inputs.synthetic && inputs.gas != 0 {
		adminHistory = owners.DRWAAdminEffects()
		if adminHistory == nil {
			return drwa.ErrSetupTransition
		}
	}
	operations, err := drwa.NewSetupOperations(drwa.ArgsSetupOperations{
		Origin:             origin,
		Registration:       ingress,
		Coordinator:        pcf.bootstrapComponents.ShardCoordinator(),
		NativeAdminHistory: adminHistory,
	})
	if err != nil {
		return err
	}
	// Q8b A control-funding prerequisite and Q9 fallback B: no additional control carrier opens a
	// value/admin effect. Require exact terminal funding in addition to
	// canonical phase evidence on the classified synthetic path.
	if inputs := pcf.drwaActivationInputs; inputs != nil && inputs.synthetic && inputs.gas != 0 {
		origin.RequirePreSealAdminPhase()
		control, controlErr := drwa.NewNativeSetupControlCompletion(owners.registrationEffects, owners.bootstrapState, owners.activationState, origin)
		if controlErr != nil {
			return controlErr
		}
		if err = operations.SetControlCompletion(control); err != nil {
			return err
		}
		operations.RequirePreOpenInventory()
		if err = operations.BindNativeSetupEmergency(owners.FinalityImport); err != nil {
			return err
		}
		accounts := pcf.state.AccountsAdapter()
		reader, e := systemSmartContracts.NewDRWABurnRoleReader(accounts, pcf.coreData.InternalMarshalizer())
		if e != nil {
			return e
		}
		if e = operations.BindNativePreSealAdmin(owners.DRWAOpenEffects(), reader); e != nil {
			return e
		}
		// The native value origin (SP2-45/46) over the same accumulator. It
		// completes the inventory only with the original emergency class.
		if e = operations.BindNativeSetupValueHistory(owners.DRWAOpenEffects()); e != nil {
			return e
		}
	}
	err = operations.SetOpenEffects(owners.DRWAOpenEffects())
	if err != nil {
		return err
	}
	// The sources of the open's two conditions on the shards' SupplyState
	// and PositionTrackingState: the seal's phase as the presenter credited
	// it, each shard's attested records checked under the metachain's CEB.
	err = operations.SetSupplyStateVerifier(origin)
	if err != nil {
		return err
	}
	err = operations.SetPositionTrackingVerifier(origin)
	if err != nil {
		return err
	}
	err = classification.SetLeaseOperation(vm.DRWASetupSealFunction, operations.Seal)
	if err != nil {
		return err
	}
	err = classification.SetLeaseOperation(vm.DRWASetupOpenFunction, operations.Open)
	if err != nil {
		return err
	}
	// The driver operations of the setup half and the readers of its two
	// carriers' callbacks, through the dispatch's registration points.
	drivers, err := drwa.NewSetupDrivers(origin)
	if err != nil {
		return err
	}
	// The drivers run only in a block the node's time source has evaluated.
	// The source is the one the metachain's native execution was bound to;
	// where the node has none yet, the drivers have none and refuse every
	// operation.
	if !check.IfNil(pcf.drwaMetaHeaderTime.source) {
		err = drivers.SetHeaderTimeSource(pcf.drwaMetaHeaderTime.source)
		if err != nil {
			return err
		}
	}
	for _, function := range []string{drwa.SetupPhaseOpenFunctionName, drwa.SetupPhaseRedriveFunctionName, drwa.LifecycleSealRedriveFunctionName} {
		err = classification.SetDriverOperation(function, drivers.Drive)
		if err != nil {
			return err
		}
	}
	// The readers of the callbacks of the setup half's two carriers, the
	// setup phase call and the lifecycle seal (one reader per carrier on a
	// node; the node's phase drivers leave both names to this installer).
	for _, carrier := range []string{drwa.SetupPhaseFunctionName, drwa.LifecycleSealFunctionName} {
		err = classification.SetCarrierOutcome(carrier, drivers.Outcome)
		if err != nil {
			return err
		}
	}
	// The exact enabled setup phases on the node's one presenter of
	// acknowledgements, where the node has it: each phase's instance
	// and check from the same origin that owns its construction.
	if presenter := owners.DRWAPhaseAcknowledgements(); presenter != nil {
		for _, phase := range origin.EnabledPhaseNames() {
			source, check, phaseErr := origin.Phase(phase)
			if phaseErr != nil {
				return phaseErr
			}
			err = presenter.SetPhase(drwa.ConvergenceFamilySetup, phase, source, check)
			if err != nil {
				return err
			}
		}
	}
	if err = pcf.bindDRWAC7Metachain(operations); err != nil {
		return err
	}
	if err = pcf.installDRWAEmergencyCaller(classification, operations, owners.funding); err != nil {
		return err
	}
	pcf.drwaSetupOrigin, pcf.drwaSetupOperations, pcf.drwaSetupDrivers = origin, operations, drivers

	return nil
}
