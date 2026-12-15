package processing_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestR47OrdinaryFactoryRefusesEmergencyClass(t *testing.T) {
	args := createMockProcessComponentsFactoryArgs()
	ordinary, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	require.NotNil(t, ordinary)
	args.DRWAEmergencySources = &r47SyntheticEmergencySources{}
	selected, err := processComp.NewProcessComponentsFactory(args)
	require.Nil(t, selected)
	require.ErrorIs(t, err, drwa.ErrEmergencyHead)
}

// TEST-ONLY synthetic source: it holds no authenticated profile, scoped
// authority, replica proof or first-head funding, so registration must fail.
type r47SyntheticEmergencySources struct{}

func (*r47SyntheticEmergencySources) IsInterfaceNil() bool { return false }
func (*r47SyntheticEmergencySources) EmergencyHead(*config.DRWAInitialProgrammeStartup, drwa.ArgsEmergencyHeadOwner) (*drwa.EmergencyHeadOwner, error) {
	return nil, drwa.ErrEmergencyHead
}
func (*r47SyntheticEmergencySources) EmergencyShardCarrier(*drwa.EmergencyHeadOwner) (vmcommon.BuiltinFunction, error) {
	return nil, drwa.ErrEmergencyHead
}
func (*r47SyntheticEmergencySources) EmergencyNativeCaller(*drwa.EmergencyHeadOwner, *drwa.SetupOperations, *drwa.CarrierFunding) (processComp.DRWAEmergencyNativeRoutes, error) {
	return processComp.DRWAEmergencyNativeRoutes{}, drwa.ErrEmergencyHead
}
