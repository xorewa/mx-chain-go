package processing

import (
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The exact selected source and writer are supplied by the root construction.
// Without them the factory publishes no root replica carrier.
func (pcf *processComponentsFactory) AttachDRWARootReplicaCarrier(carrier *drwa.RootNativeReplicaCarrier) error {
	if pcf == nil || carrier == nil || pcf.drwaRootReplicaCarrier != nil || pcf.drwaShardClassification != nil {
		return drwa.ErrRootEffectivity
	}
	pcf.drwaRootReplicaCarrier = carrier
	return nil
}

func (pcf *processComponentsFactory) installDRWARootReplicaCarrier(
	accounts state.AccountsAdapter, builtIns vmcommon.BuiltInFunctionContainer) error {
	if pcf == nil || pcf.drwaRootReplicaCarrier == nil {
		return nil
	}
	if !pcf.isDRWADeployment() {
		return drwa.ErrRootEffectivity
	}
	return drwa.InstallRootNativeReplicaCarrier(builtIns, accounts, pcf.drwaRootReplicaCarrier)
}
