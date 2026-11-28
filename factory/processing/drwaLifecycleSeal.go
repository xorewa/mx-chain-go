package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// installDRWALifecycleSeal creates the lifecycle seal owner of an execution
// shard on a DRWA deployment: its protected call is added to the processing
// built-in container only, and it becomes the seal check of the destination
// of protected admin legs, whichever binding source is installed there later.
// installDRWAShardRegistry calls it with the destination it has just
// installed. On any other node nothing is created.
func (pcf *processComponentsFactory) installDRWALifecycleSeal(
	accounts state.AccountsAdapter,
	builtIns vmcommon.BuiltInFunctionContainer,
	adminEffects *drwa.AdminEffectFunction,
) (*drwa.LifecycleSeal, error) {
	if !pcf.isDRWADeployment() {
		return nil, nil
	}

	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	dependencies, err := pcf.newDRWALocalDependencyGate(accounts)
	if err != nil {
		return nil, err
	}
	seal, err := drwa.NewLifecycleSeal(drwa.ArgsLifecycleSeal{
		Accounts:     accounts,
		Marshaller:   pcf.coreData.InternalMarshalizer(),
		Hasher:       pcf.coreData.Hasher(),
		Shard:        coordinator.SelfId(),
		Shards:       coordinator.NumberOfShards(),
		RecordBytes:  pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		Dependencies: dependencies,
	})
	if err != nil {
		return nil, err
	}
	err = adminEffects.SetSealGate(seal)
	if err != nil {
		return nil, err
	}
	err = builtIns.Add(drwa.LifecycleSealFunctionName, seal.Function())
	if err != nil {
		return nil, err
	}

	return seal, nil
}

// installDRWALifecycleSealOrigin creates the metachain node's owner of the
// setup seal's replication over the node's funding owner, and installs it as
// the owner of the setup family on the node's convergence host. Replication
// has no caller until the row that owns the setup ingress calls it (SP2-38).
func (pcf *processComponentsFactory) installDRWALifecycleSealOrigin(
	accounts state.AccountsAdapter,
	host *drwa.ConvergenceHost,
	funding *drwa.CarrierFunding,
) (*drwa.LifecycleSealOrigin, error) {
	dependencies, err := pcf.newDRWALocalDependencyGate(accounts)
	if err != nil {
		return nil, err
	}
	seal, err := drwa.NewLifecycleSealOrigin(drwa.ArgsLifecycleSealOrigin{
		Accounts:     accounts,
		Marshaller:   pcf.coreData.InternalMarshalizer(),
		Hasher:       pcf.coreData.Hasher(),
		Funding:      funding,
		Shards:       pcf.bootstrapComponents.ShardCoordinator().NumberOfShards(),
		RecordBytes:  pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		Dependencies: dependencies,
	})
	if err != nil {
		return nil, err
	}
	err = host.SetFamilyOwner(drwa.ConvergenceFamilySetup, seal)
	if err != nil {
		return nil, err
	}

	return seal, nil
}

// drwaLocalDependencyGateOf returns the local dependency gate of the shard
// node whose processing built-ins these are, for the row that installs the
// CEB decoder; nil when the node has no seal call. On the metachain the gate
// is the seal origin's (LifecycleSealOrigin.Dependencies).
func drwaLocalDependencyGateOf(builtIns vmcommon.BuiltInFunctionContainer) *drwa.LocalDependencyGate {
	installed, err := builtIns.Get(drwa.LifecycleSealFunctionName)
	if err != nil {
		return nil
	}
	seal := drwa.LifecycleSealOf(installed)
	if seal == nil {
		return nil
	}
	return seal.Dependencies()
}

// newDRWALocalDependencyGate creates the node's local dependency gate over
// the node's account store. No decoder is installed here: the row that produces CEBs installs
// its own (SP2-38 for the genesis CEB, SP2-52 for its successors). Until then
// the gate refuses, and with it every acknowledgement and every phase that
// depends on a CEB's dependencies.
func (pcf *processComponentsFactory) newDRWALocalDependencyGate(accounts state.AccountsAdapter) (*drwa.LocalDependencyGate, error) {
	// The seal owners name a missing store themselves.
	if check.IfNil(accounts) {
		return nil, drwa.ErrLifecycleSeal
	}
	return drwa.NewLocalDependencyGate(drwa.ArgsLocalDependencyGate{
		Accounts:    accounts,
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
	})
}
