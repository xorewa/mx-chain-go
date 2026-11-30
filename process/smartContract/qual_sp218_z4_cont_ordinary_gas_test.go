package smartContract

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestQualSP218Z4ContOrdinaryGasSchedule(t *testing.T) {
	sc := &scProcessor{
		enableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		builtInGasCosts:     map[string]uint64{core.BuiltInFunctionESDTTransfer: 75},
	}
	measured, err := sc.computeBuiltInFuncGasUsed(process.MoveBalance, core.BuiltInFunctionESDTTransfer, 230, 155, false)
	require.NoError(t, err)
	require.Equal(t, uint64(75), measured)
	contract, err := sc.computeBuiltInFuncGasUsed(process.SCInvoking, core.BuiltInFunctionESDTTransfer, 230, 120, false)
	require.NoError(t, err)
	require.Equal(t, uint64(75), contract)
}
