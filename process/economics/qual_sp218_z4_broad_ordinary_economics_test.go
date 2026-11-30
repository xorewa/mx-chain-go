package economics_test

import (
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

func TestQualSP218Z4BroadOrdinaryFeeReadback(t *testing.T) {
	ed, err := economics.NewEconomicsData(createArgsForEconomicsData(0.5))
	require.NoError(t, err)
	tx := &transaction.Transaction{GasPrice: 1000, GasLimit: 800, Value: big.NewInt(1), Data: []byte("abc")}
	refund := big.NewInt(1500)
	require.Equal(t, uint64(3), ed.ComputeGasUnitsFromRefundValue(tx, refund, 0))
	require.Equal(t, big.NewInt(1500), refund)
	move, processing := ed.SplitTxGasInCategories(tx)
	require.Equal(t, uint64(503), move)
	require.Equal(t, uint64(297), processing)
	require.InDelta(t, 0.1, ed.LeaderPercentage(), 0.000001)
	require.InDelta(t, 0.1, ed.ProtocolSustainabilityPercentage(), 0.000001)
}
