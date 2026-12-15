package processing

import (
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// selectedEmergencyPricing installs one explicit class price in the existing
// funding owner. Nil selection preserves the native gas-schedule source.
func (pcf *processComponentsFactory) selectedEmergencyPricing(native drwa.CarrierPriceSource) (drwa.CarrierPriceSource, error) {
	selected := pcf.drwaEmergencyRouteSelection
	if selected == nil {
		return native, nil
	}
	prices, err := drwa.NewSelectedEmergencyCarrierPricing(native, selected.Prices, selected.Price)
	if err != nil {
		return nil, drwa.ErrEmergencyHead
	}
	return prices, nil
}

// bindEmergencyPreprocessors binds both execution and proposal readers before
// either block processor becomes runnable. Nil selection leaves them untouched.
func bindEmergencyPreprocessors(ready preprocess.EmergencySCRReadiness, containers ...process.PreProcessorsContainer) error {
	for _, container := range containers {
		preprocessor, err := container.Get(block.SmartContractResultBlock)
		if err != nil {
			return err
		}
		installer, ok := preprocessor.(interface {
			InstallEmergencyReadiness(preprocess.EmergencySCRReadiness) error
		})
		if !ok {
			return drwa.ErrEmergencyHead
		}
		if err = installer.InstallEmergencyReadiness(ready); err != nil {
			return err
		}
	}
	return nil
}

func (pcf *processComponentsFactory) installDRWAEmergencyShardRoute(
	importer process.DRWAFinalityImportHandler, builtIns vmcommon.BuiltInFunctionContainer,
	containers ...process.PreProcessorsContainer,
) error {
	selected := pcf.drwaEmergencyRouteSelection
	if selected == nil {
		return nil
	}
	if !pcf.isDRWADeployment() {
		return drwa.ErrEmergencyHead
	}
	owner, ok := importer.(*drwa.FinalityImport)
	if !ok {
		return drwa.ErrEmergencyHead
	}
	ready, err := owner.InstallNativeEmergencyDestination(builtIns, selected)
	if err != nil {
		return err
	}
	return bindEmergencyPreprocessors(ready, containers...)
}

func (pcf *processComponentsFactory) installDRWAEmergencyMetaRoute(
	classification *drwa.MetaClassification, builtIns vmcommon.BuiltInFunctionContainer,
	containers ...process.PreProcessorsContainer,
) error {
	selected := pcf.drwaEmergencyRouteSelection
	if selected == nil {
		return nil
	}
	if !pcf.isDRWADeployment() || pcf.drwaSetupOperations == nil {
		return drwa.ErrEmergencyHead
	}
	ready, err := pcf.drwaSetupOperations.InstallNativeEmergencyRoute(builtIns, classification, selected)
	if err != nil {
		return err
	}
	return bindEmergencyPreprocessors(ready, containers...)
}
