package processing

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

type r24SP222ObservedFeeOwner struct {
	process.TransactionFeeHandler
	observe func(cost, dev *big.Int, hash []byte)
}

func (o *r24SP222ObservedFeeOwner) ProcessTransactionFee(cost, dev *big.Int, hash []byte) {
	o.TransactionFeeHandler.ProcessTransactionFee(cost, dev, hash)
	o.observe(cost, dev, hash)
}

// The actual shard accumulator and the exact source-era bytes written by the
// native publication path must agree, including fees (not merely the root).
func TestQualR24SP222InstalledShardWriterFeeCorrespondence(t *testing.T) {
	snap, life := r22JoinShardRun(t, true, false, false, true)
	require.Equal(t, snap.Result, life.PublishedResult)
	result := &block.ExecutionResult{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(result, life.PublishedResult))
	require.Equal(t, snap.Root, result.GetRootHash())
	require.Positive(t, result.GetAccumulatedFees().Sign())
	require.Equal(t, snap.Fees, result.GetAccumulatedFees().String())
	require.Equal(t, snap.DevFees, result.GetDeveloperFees().String())
	require.GreaterOrEqual(t, snap.GasProvided, snap.GasRefunded+snap.GasPenalized)
	require.Equal(t, snap.GasProvided-snap.GasRefunded-snap.GasPenalized, result.GetGasUsed())
}

// The saturated fixture selects exactly the two same-shard ordinary
// transactions. The actual debit and fee owner's result must conserve funds.
func TestQualR24SP222D07LocalPayerAccounting(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		snap, life := r24JoinShardRun(t, enabled, true, false, false, true)
		require.Equal(t, life.ProcessedRoot, snap.Root)
		require.Zero(t, life.AfterJournal)
	}
}
