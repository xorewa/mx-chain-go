package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// TEST-ONLY synthetic fixture. Its operation always refuses and has no
// authority or ability to write a head. It exercises factory installation,
// not OP09/19 admission or an authentic source selection.
type r47SyntheticNativeCaller struct {
	function string
	price    drwa.CarrierPrice
	called   bool
}

func (s *r47SyntheticNativeCaller) IsInterfaceNil() bool { return s == nil }
func (s *r47SyntheticNativeCaller) EmergencyHead(_ *config.DRWAInitialProgrammeStartup, args drwa.ArgsEmergencyHeadOwner) (*drwa.EmergencyHeadOwner, error) {
	args.Domain = []byte("TEST-ONLY synthetic emergency domain")
	args.Policy = &r47SyntheticEmergencyPolicy{}
	return drwa.NewEmergencyHeadOwner(args)
}

type r47SyntheticEmergencyPolicy struct{}

func (*r47SyntheticEmergencyPolicy) IsInterfaceNil() bool { return false }
func (*r47SyntheticEmergencyPolicy) ReadEmergencyProfile([]byte) (drwa.EmergencyHeadProfile, error) {
	return drwa.EmergencyHeadProfile{}, drwa.ErrEmergencyHead
}
func (*r47SyntheticEmergencyPolicy) CurrentEmergencyContext(drwa.EmergencyHeadSubject) (drwa.EmergencyHeadContext, error) {
	return drwa.EmergencyHeadContext{}, drwa.ErrEmergencyHead
}
func (*r47SyntheticEmergencyPolicy) VerifyEmergencyAuthorization(drwa.EmergencyHeadProposal, drwa.EmergencyHeadContext, []byte) error {
	return drwa.ErrEmergencyHead
}
func (*r47SyntheticEmergencyPolicy) FinalizationGas(int, int) uint64 { return 0 }
func (s *r47SyntheticNativeCaller) EmergencyShardCarrier(*drwa.EmergencyHeadOwner) (vmcommon.BuiltinFunction, error) {
	return nil, drwa.ErrEmergencyHead
}
func (s *r47SyntheticNativeCaller) EmergencyNativeCaller(*drwa.EmergencyHeadOwner, *drwa.SetupOperations, *drwa.CarrierFunding) (DRWAEmergencyNativeRoutes, error) {
	s.called = true
	return DRWAEmergencyNativeRoutes{Function: s.function, Driver: func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
		return nil, 0, drwa.ErrEmergencyHead
	}, Outcome: func(*vmcommon.ContractCallInput) (uint64, error) { return 0, drwa.ErrEmergencyHead }, FirstHeadPrice: s.price}, nil
}

func TestR47SyntheticNativeCallerRequiresInstalledSourceAndExactFunding(t *testing.T) {
	const function = "DRWAR47SyntheticEmergencyFixture"
	price := drwa.CarrierPrice{Source: 13, Destination: 17, Success: 19, Refund: 23, Completion: 29}
	schedule := qualSP238HSchedule()
	for field, value := range map[string]uint64{"Source": price.Source, "Destination": price.Destination,
		"Success": price.Success, "Refund": price.Refund, "Completion": price.Completion} {
		schedule[drwa.CarrierCostSection][drwa.EmergencyHeadCarrierClass+field] = value
	}
	genesis, _ := qualSP238HGenesis(t)
	w := qualSP238ELeaseWithSchedule(t, genesis, schedule)
	pcf, classification, setup, funding := w.node.pcf, w.node.owner, w.node.pcf.drwaSetupOperations, w.owners.funding
	require.NotNil(t, setup)
	builtIns := vmBuiltins.NewBuiltInFunctionContainer()
	require.NoError(t, pcf.installDRWAEmergencyMetachainCarrierName(builtIns))
	require.Empty(t, builtIns.Keys(), "nil source leaves the outbound carrier absent")
	require.NoError(t, pcf.installDRWAEmergencyShardCarrier(builtIns))
	require.Empty(t, builtIns.Keys(), "nil source leaves shard stage absent")
	require.NoError(t, pcf.installDRWAEmergencyCaller(classification, setup, funding), "nil source leaves caller unregistered")
	source := &r47SyntheticNativeCaller{function: function, price: price}
	pcf.drwaEmergencySources = source
	require.ErrorIs(t, pcf.buildDRWAEmergencyHead(), drwa.ErrEmergencyHead, "a fixture without scoped authority/profile cannot register a class")
	require.Nil(t, pcf.drwaEmergencyHeadOwner)
	require.ErrorIs(t, pcf.installDRWAEmergencyMetachainCarrierName(builtIns), drwa.ErrEmergencyHead)
	require.ErrorIs(t, pcf.installDRWAEmergencyShardCarrier(builtIns), drwa.ErrEmergencyHead)
	require.Empty(t, builtIns.Keys())
	pcf.drwaEmergencySources, pcf.drwaEmergencyHeadOwner = source, &drwa.EmergencyHeadOwner{}
	source.price.Source++
	require.ErrorIs(t, pcf.installDRWAEmergencyCaller(classification, setup, funding), drwa.ErrCarrierFunding)
	source.price = price
	require.ErrorIs(t, pcf.installDRWAEmergencyCaller(classification, nil, funding), drwa.ErrEmergencyHead)
	require.NoError(t, pcf.installDRWAEmergencyCaller(classification, setup, funding))
	require.True(t, source.called)
	require.Error(t, pcf.installDRWAEmergencyCaller(classification, setup, funding), "native function registered only once")
}
