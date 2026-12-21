package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"

	mainFactory "github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract/builtInFunctions"
	"github.com/multiversx/mx-chain-go/vm"
)

// newDRWANativeDirectHolderOwner binds the actual execution shard's native
// store, parser, gas schedule, classifier, setup and holder readers. It does
// not register a builtin, affect ordinary nodes, or create a second fee owner.
func (pcf *processComponentsFactory) newDRWANativeDirectHolderOwner(dns map[string]struct{}, payable vmcommon.PayableHandler, nativeContainer vmcommon.BuiltInFunctionContainer, transferParser vmcommon.ESDTTransferParser) (*drwa.NativeDirectHolderOwner, error) {
	if !pcf.isDRWADeployment() {
		return nil, nil
	}
	if pcf.drwaSetupShard == nil || pcf.drwaHolderDecisionAdmission == nil ||
		pcf.drwaShardClassification == nil || pcf.drwaNativeValidationSource == nil {
		return nil, vm.DRWAConfigFault("newDRWANativeDirectHolderOwner")
	}
	accounts, ok := pcf.state.AccountsAdapter().(vmcommon.AccountsAdapter)
	if !ok || check.IfNil(accounts) {
		return nil, vm.DRWAConfigFault("newDRWANativeDirectHolderOwner")
	}
	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	// Same native creator inputs as createBuiltInFunctionContainer, but the
	// operation-local guarded creator does not register a schedule subscriber.
	crawler, err := mainFactory.DecodeAddresses(pcf.coreData.AddressPubKeyConverter(), pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses)
	if err != nil {
		return nil, err
	}
	allowed, err := builtInFunctions.GetAllowedAddress(coordinator, crawler)
	if err != nil {
		return nil, err
	}
	dnsV2, err := mainFactory.DecodeAddresses(pcf.coreData.AddressPubKeyConverter(), pcf.config.BuiltInFunctions.DNSV2Addresses)
	if err != nil {
		return nil, err
	}
	mapDNSV2 := make(map[string]struct{}, len(dnsV2))
	for _, address := range dnsV2 {
		mapDNSV2[string(address)] = struct{}{}
	}
	profile, _ := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
	ingress, err := drwa.NativeInitialSupplyIngressOf(nativeContainer, pcf.drwaSetupShard)
	if err != nil {
		return nil, err
	}
	if check.IfNil(ingress) {
		actual, e := drwa.NewClassifiedNativeInitialSupplyIngress(pcf.drwaSetupShard, pcf.drwaHolderDecisionAdmission)
		if e != nil {
			return nil, e
		}
		if e = drwa.BindNativeInitialSupplyIngress(nativeContainer, pcf.drwaSetupShard, actual); e != nil {
			return nil, e
		}
	}
	current, err := drwa.NewNativeDirectPositionContext(pcf.drwaSetupShard, pcf.drwaHolderDecisionAdmission)
	if err != nil {
		return nil, err
	}
	owner, err := drwa.NewNativeDirectHolderOwner(drwa.ArgsNativeDirectHolderOwner{
		Classifier: pcf.drwaShardClassification,
		Setup:      pcf.drwaSetupShard,
		Holder:     pcf.drwaHolderDecisionAdmission,
		Builtins: nativeBuiltins.ArgsCreateBuiltInFunctionContainer{
			MapDNSAddresses:                  dns,
			MapDNSV2Addresses:                mapDNSV2,
			Marshalizer:                      pcf.coreData.InternalMarshalizer(),
			Accounts:                         accounts,
			ShardCoordinator:                 coordinator,
			EnableEpochsHandler:              pcf.coreData.EnableEpochsHandler(),
			GuardedAccountHandler:            pcf.bootstrapComponents.GuardedAccountHandler(),
			ConfigAddress:                    allowed,
			MaxNumOfAddressesForTransferRole: pcf.config.BuiltInFunctions.MaxNumAddressesInTransferRole,
		},
		NativeContainer:     nativeContainer,
		TransferParser:      transferParser,
		GasSchedule:         pcf.gasSchedule,
		Payable:             payable,
		Source:              *pcf.drwaNativeValidationSource,
		OriginalStorage:     pcf.data.StorageService(),
		EnforcedAt:          pcf.drwaConfigurationCandidate.Enabled,
		PositiveAmountBytes: profile.PositiveAmountBytes,
		DirectHolderGas:     profile.DirectHolderTransferGas,
		// The actual classified continuing-state reader is separate from
		// readiness; independent selected resource and policy remain required.
		Current: current,
	})
	if err != nil {
		return nil, err
	}
	if err = owner.BindNativeFirstOpenValueQuiescence(); err != nil {
		return nil, err
	}
	if err = pcf.drwaBindNativeOriginals(owner); err != nil {
		return nil, err
	}
	return owner, nil
}
