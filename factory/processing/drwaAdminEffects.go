package processing

import (
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// drwaDomain returns the network domain of the deployment identity this node
// has open, or nil when none is open.
func (pcf *processComponentsFactory) drwaDomain() []byte {
	owner := &pcf.drwaIdentityOwner
	owner.mutex.Lock()
	unit := owner.unit
	owner.mutex.Unlock()
	return unit.Domain()
}

// drwaAdminEffectFunctionOf returns the destination of protected admin legs
// installed in a processing built-in container, or nil when it has none. The
// row that owns the shard's local bindings installs its binding source on it.
func drwaAdminEffectFunctionOf(builtIns vmcommon.BuiltInFunctionContainer) *drwa.AdminEffectFunction {
	installed, err := builtIns.Get(drwa.AdminEffectFunctionName)
	if err != nil {
		return nil
	}
	function, _ := installed.(*drwa.AdminEffectFunction)
	return function
}

// installDRWAAdminEffects adds the destination of protected admin legs to the
// processing built-in container of an execution shard on a DRWA deployment.
// installDRWAShardRegistry calls it with the registry it has just created.
// On any other node nothing is created. The binding source installed here is
// the one of a registration's legs before activation
// (drwa.RegistrationBindingSource); every other leg is refused.
func (pcf *processComponentsFactory) installDRWAAdminEffects(
	accounts state.AccountsAdapter,
	builtIns vmcommon.BuiltInFunctionContainer,
	registry drwa.TokenClassifier,
	bindGenesis ...func(*drwa.AdminEffectFunction, drwa.AdminEffectBindingSource) error,
) (*drwa.AdminEffectFunction, error) {
	if !pcf.isDRWADeployment() {
		return nil, nil
	}

	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	function, err := drwa.NewAdminEffectFunction(drwa.ArgsAdminEffectFunction{
		Accounts:    accounts,
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		Classifier:  registry,
		BuiltIns:    builtIns,
		Shard:       coordinator.SelfId(),
		ShardOf:     coordinator.ComputeId,
		Domain:      pcf.drwaDomain,
		RecordBytes: pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
	})
	if err != nil {
		return nil, err
	}
	// The shard's binding source for the legs of a registration before the
	// token's activation (SP2-38; owner decision 33.1 A): the two readiness
	// effects of a registered token this shard has not activated. The
	// bindings of an activated token are other rows' sources; none exists,
	// so every such leg is still refused.
	source, err := drwa.NewRegistrationBindingSource(accounts, pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(),
		pcf.drwaInitialProgrammeStartup.Limits.RecordBytes)
	if err != nil {
		return nil, err
	}
	bind := (*drwa.AdminEffectFunction).SetGenesisBindingSource
	if len(bindGenesis) != 0 {
		bind = bindGenesis[0]
	}
	err = bind(function, source)
	if err != nil {
		return nil, err
	}

	if err = builtIns.Add(drwa.AdminEffectFunctionName, function); err != nil {
		return nil, err
	}
	return function, nil
}
