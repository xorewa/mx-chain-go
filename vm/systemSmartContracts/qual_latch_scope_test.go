package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// LATCH finding 1. The execution latch (drwaPublicCall.go retainDRWAExecutionError,
// e.g. the driver path for vm.ErrDRWAValidatorSetUnavailable) is reachable
// only through a context with a DRWA classifier (eei.go: drwaClassifierConfigured
// is args.DRWAClassifier != nil). The factory installs a classifier only on
// a DRWA deployment (factory/processing drwaClassification.go isDRWADeployment:
// candidate and initial programme startup), the same configuration that
// installs the epoch readiness check (node/nodeRunner.go installDRWAStartupSets).
// Without a classifier every DRWA entry is native: no driver, no latch.
func TestQualLatchUnreachableWithoutDRWAClassifier(t *testing.T) {
	host, err := NewVMContext(createDefaultEeiArgs())
	require.NoError(t, err)
	require.False(t, host.drwaClassifierConfigured)
	for _, function := range []string{"DRWAOpenRegistrationReadiness", "DRWAAcknowledgeAdminEffect", "DRWARedriveRegistryDelta"} {
		output, taken, driveErr := host.driveDRWARegistration(&vmcommon.ContractCallInput{RecipientAddr: core.ESDTSCAddress, Function: function,
			VMInput: vmcommon.VMInput{CallValue: big.NewInt(0)}})
		require.NoError(t, driveErr, function)
		require.False(t, taken, function)
		require.Nil(t, output, function)
	}
	executed := 0
	_, err = host.executeWithDRWAErrorCheck(func() (*vmcommon.VMOutput, error) {
		executed++
		return nil, vm.ErrDRWAValidatorSetUnavailable
	})
	require.ErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable, "the native call's own error is returned unchanged")
	require.Equal(t, 1, executed)
	require.NoError(t, host.DRWAExecutionError(), "no latch without a classifier")
	require.Nil(t, host.drwaExecutionError.Load())
}
