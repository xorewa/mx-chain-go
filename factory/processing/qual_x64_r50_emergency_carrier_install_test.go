package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/vmcommonMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

type x64R50RefusingCarrierSource struct{ *x64R50RefusingHeadSource }

func (*x64R50RefusingCarrierSource) EmergencyShardCarrier(*drwa.EmergencyHeadOwner) (vmcommon.BuiltinFunction, error) {
	return &vmcommonMocks.BuiltInFunctionExecutableStub{ProcessBuiltinFunctionCalled: func(vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		return nil, drwa.ErrEmergencyHead
	}}, nil
}

func TestQualX64R50RefusingEmergencyCarrierInstallsOnlyOnce(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	pcf := node.pcf
	pcf.drwaEmergencySources = &x64R50RefusingCarrierSource{x64R50RefusingHeadSource: &x64R50RefusingHeadSource{}}
	require.ErrorIs(t, pcf.installDRWAEmergencyShardCarrier(nil), drwa.ErrEmergencyHead)
	container := vmBuiltins.NewBuiltInFunctionContainer()
	require.NoError(t, pcf.installDRWAEmergencyShardCarrier(container))
	require.Contains(t, container.Keys(), drwa.EmergencyHeadCarrierFunction)
	require.Error(t, pcf.installDRWAEmergencyShardCarrier(container), "a second registration cannot replace the carrier")
	meta := vmBuiltins.NewBuiltInFunctionContainer()
	require.NoError(t, pcf.installDRWAEmergencyMetachainCarrierName(meta))
	require.Contains(t, meta.Keys(), drwa.EmergencyHeadCarrierFunction)
	require.Error(t, pcf.installDRWAEmergencyMetachainCarrierName(meta), "a second registration cannot replace the carrier name")
}
