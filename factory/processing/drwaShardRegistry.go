package processing

import (
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// installDRWAShardRegistry creates the registry projection of the processing
// store of an execution shard on a DRWA deployment. It becomes the registry
// source of the shard classifier, its delta call and the destination of
// protected admin legs are added to the processing built-in container only,
// and it is returned as the block processor's classification handler. On any other node nothing is created and the
// returned handler is nil.
func (pcf *processComponentsFactory) installDRWAShardRegistry(
	accounts state.AccountsAdapter,
	builtIns vmcommon.BuiltInFunctionContainer,
) (process.DRWAClassificationHandler, error) {
	if !pcf.isDRWADeployment() {
		return nil, nil
	}
	if pcf.drwaShardClassification != nil || pcf.drwaShardRegistrySource != nil {
		// The classifier of this node was already created without this source.
		return nil, drwa.ErrInvalidRegistryDelta
	}

	registry, err := drwa.NewShardRegistry(accounts, pcf.bootstrapComponents.ShardCoordinator().SelfId())
	if err != nil {
		return nil, err
	}
	err = builtIns.Add(drwa.RegistryDeltaFunctionName, registry.DeltaFunction())
	if err != nil {
		return nil, err
	}
	// The destination of protected admin legs classifies by this registry and
	// lives in the same container.
	adminEffects, err := pcf.installDRWAAdminEffects(accounts, builtIns, registry)
	if err != nil {
		return nil, err
	}
	if err = pcf.installDRWARootReplicaCarrier(accounts, builtIns); err != nil {
		return nil, err
	}
	// The lifecycle seal of the shard: its replicated call, and the seal
	// check of every protected admin leg.
	seal, err := pcf.installDRWALifecycleSeal(accounts, builtIns, adminEffects)
	if err != nil {
		return nil, err
	}
	if err = seal.Dependencies().BindRegistryHistory(registry); err != nil {
		return nil, err
	}
	// The setup phases the shard produces itself (SP2-38), over the same
	// dependency gate: one gate per node.
	err = pcf.installDRWASetupShard(accounts, builtIns, seal)
	if err != nil {
		return nil, err
	}
	// The approved supply name is reserved only on the admitted native
	// execution shard; it never executes through generic VM dispatch.
	if err = drwa.InstallNativeInitialSupplyOriginal(builtIns, pcf.drwaSetupShard); err != nil {
		return nil, err
	}
	// P03: reserve only the two reviewed synthetic holder original functions.
	// The ordinary native dispatch cannot execute either of these entries.
	if _, synthetic := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); synthetic {
		if err = drwa.InstallNativeHolderDecisionOriginals(builtIns, pcf.drwaSetupShard, pcf.drwaHolderDecisionAdmission); err != nil {
			return nil, err
		}
	}
	// Q9 fallback B: install all three consumers of the same native role
	// holder history together on the classified synthetic lifecycle path.
	if inputs := pcf.drwaActivationInputs; inputs != nil && inputs.synthetic && inputs.gas != 0 {
		if err = drwa.BindNativePreSealRoleInventory(pcf.drwaSetupShard, registry, adminEffects); err != nil {
			return nil, err
		}
		current, currentErr := drwa.NewCurrentSetupRoleBinding(pcf.drwaSetupShard)
		if currentErr != nil {
			return nil, currentErr
		}
		if err = adminEffects.SetBindingSource(current); err != nil {
			return nil, err
		}
	}
	pcf.drwaAdminEffectDestination = adminEffects
	pcf.drwaShardRegistrySource = registry

	return registry, nil
}
