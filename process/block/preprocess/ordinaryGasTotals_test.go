package preprocess_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryGasTotalsIncludeScheduledAndUnscheduled(t *testing.T) {
	t.Parallel()
	gc, err := preprocess.NewGasComputation(&economicsmocks.EconomicsHandlerMock{}, &testscommon.TxTypeHandlerMock{}, createEnableEpochsHandler())
	require.NoError(t, err)
	require.Zero(t, gc.TotalGasProvidedWithScheduled())
	gc.SetGasProvided(200, []byte("ordinary"))
	gc.SetGasProvidedAsScheduled(350, []byte("scheduled"))
	require.EqualValues(t, 550, gc.TotalGasProvidedWithScheduled())
	gc.RemoveGasProvidedAsScheduled([][]byte{[]byte("scheduled")})
	require.EqualValues(t, 200, gc.TotalGasProvidedWithScheduled())
	gc.RemoveGasProvided([][]byte{[]byte("ordinary")})
	require.Zero(t, gc.TotalGasProvidedWithScheduled())
}
