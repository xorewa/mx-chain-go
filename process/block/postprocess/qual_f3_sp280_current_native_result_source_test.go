package postprocess

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Independently specified ordinary capture identities and amounts (F4 model
// C inputs O1/O2). This exercises only actual native provisional workset DATA;
// it does not claim that any execution, membership or economic event occurred.
func TestQualF3SP280OrdinaryCurrentResultProductionData(t *testing.T) {
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	pool := dataPool.NewCurrentBlockTransactionsPool()
	owner, err := NewIntermediateResultsProcessor(ArgsNewIntermediateResultsProcessor{
		Hasher: hash, Marshalizer: mar, Coordinator: coord, PubkeyConv: converter,
		Store: dataRetriever.NewChainStorer(), BlockType: block.SmartContractResultBlock, CurrTxs: pool,
		EconomicsFee: &economicsmocks.EconomicsHandlerMock{}, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
		TxExecutionOrderHandler: ordering.NewOrderedCollection(),
	})
	require.NoError(t, err)

	sender, local, remote := bytes.Repeat([]byte{0x32}, 32), bytes.Repeat([]byte{0x34}, 32), bytes.Repeat([]byte{0x35}, 32)
	require.Equal(t, uint32(0), coord.ComputeId(sender))
	require.Equal(t, uint32(0), coord.ComputeId(local))
	require.Equal(t, uint32(1), coord.ComputeId(remote))
	results := []*smartContractResult.SmartContractResult{
		{Nonce: 11, Value: big.NewInt(7), SndAddr: sender, RcvAddr: local,
			OriginalTxHash: hash.Compute("ordinary-original-A"), PrevTxHash: hash.Compute("ordinary-previous-A")},
		{Nonce: 12, Value: big.NewInt(12), SndAddr: sender, RcvAddr: remote,
			OriginalTxHash: hash.Compute("ordinary-original-B"), PrevTxHash: hash.Compute("ordinary-previous-B")},
	}
	var keys [][]byte
	for _, result := range results {
		key, err := core.CalculateHash(mar, hash, result)
		require.NoError(t, err)
		keys = append(keys, key)
		require.NoError(t, owner.AddIntermediateTransactions([]data.TransactionHandler{result}, result.OriginalTxHash))
	}
	observe := func(i int) CurrentNativeSCRProductionData {
		t.Helper()
		raw, err := mar.Marshal(results[i])
		require.NoError(t, err)
		key := bytes.Clone(keys[i])
		got, err := owner.ReadCurrentNativeSCRProductionData(key, len(raw)+len(key))
		require.NoError(t, err)
		require.Equal(t, keys[i], got.ResultHash)
		require.Equal(t, uint32(0), got.ProducerShard)
		require.Equal(t, uint32(0), got.SenderShard)
		require.Equal(t, uint32(i), got.ReceiverShard)
		require.Equal(t, results[i], got.Result)
		key[0] ^= 1
		require.Equal(t, keys[i], got.ResultHash)
		return got
	}
	first := observe(0)
	second := observe(1)
	first.Result.Value.SetInt64(999)
	first.Result.OriginalTxHash[0] ^= 1
	first.ResultHash[0] ^= 1
	observe(0)
	require.Equal(t, results[1], second.Result)
	require.Equal(t, results[0], owner.GetAllCurrentFinishedTxs()[string(keys[0])])

	// The native current workset is ephemeral. Starting the next ordinary
	// block removes it; that does not mean no earlier operation occurred.
	owner.CreateBlockStarted()
	absent, err := owner.ReadCurrentNativeSCRProductionData(keys[0], 4096)
	require.ErrorIs(t, err, process.ErrMissingTransaction)
	require.Nil(t, absent.Result)
	require.Equal(t, results[1], second.Result)
}
