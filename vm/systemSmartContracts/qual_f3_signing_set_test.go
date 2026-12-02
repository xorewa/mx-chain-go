package systemSmartContracts

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualF3DriverSigningSetUnavailable(t *testing.T) {
	owner := &qualSP238Driver{publicClassifier: &publicClassifier{}, err: errors.New("ordinary refusal")}
	contract, context := qualSP234Contract(t, owner, core.FungibleESDT)
	call := qualSP238Input(vmData.DirectCall, "DRWADriverFixture", core.ESDTSCAddress)
	context.SetGasProvided(call.GasProvided)
	require.Equal(t, vmcommon.UserError, contract.Execute(call))
	require.NoError(t, context.drwaExecutionAvailabilityError())

	owner.err = errors.Join(errors.New("driver"), vm.ErrDRWAValidatorSetUnavailable)
	context.SetGasProvided(call.GasProvided)
	out, err := context.executeDRWAESDTCall(call, func() (*vmcommon.VMOutput, error) {
		t.Fatal("must not fall back to the ordinary contract")
		return nil, nil
	})
	require.Nil(t, out)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
	require.Equal(t, call.GasProvided, context.GasLeft())
	require.Empty(t, context.outputAccounts)
	require.ErrorIs(t, context.drwaExecutionAvailabilityError(), vm.ErrDRWAValidatorSetUnavailable)

	ordinary, _ := qualSP234Contract(t, nil, core.FungibleESDT)
	require.Equal(t, vmcommon.FunctionNotFound, ordinary.Execute(call))
}
