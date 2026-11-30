package preprocess

import (
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

func TestQualSP218Z4BroadOrdinaryMiniBlockBodyEquality(t *testing.T) {
	processor := &transactions{basePreProcess: &basePreProcess{hasher: blake2b.NewBlake2b(), marshalizer: &marshal.GogoProtoMarshalizer{}}}
	// Two independently constructed, equivalent ordinary block bodies.
	build := func() block.MiniBlockSlice {
		return block.MiniBlockSlice{
			&block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("ordinary one"), []byte("ordinary two")}},
			&block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{[]byte("ordinary three")}},
		}
	}
	require.NoError(t, processor.checkMiniBlocks(build(), build()))
	require.NoError(t, processor.checkMiniBlocks(block.MiniBlockSlice{}, block.MiniBlockSlice{}))
}

func TestQualSP218Z4BroadOrdinaryScheduledMetadata(t *testing.T) {
	coordinator := mock.NewMultiShardsCoordinatorMock(2)
	coordinator.ComputeIdCalled = func(addr []byte) uint32 { return uint32(addr[31]) }
	store, err := NewTxsForBlock(coordinator)
	require.NoError(t, err)
	processor := &transactions{basePreProcess: &basePreProcess{gasTracker: gasTracker{shardCoordinator: coordinator}}, txsForCurrBlock: store}
	sender, receiver := make([]byte, 32), make([]byte, 32)
	sender[0], receiver[0], receiver[31] = 1, 2, 1
	first := &transaction.Transaction{Nonce: 3, SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(7)}
	second := &transaction.Transaction{Nonce: 4, SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(9)}
	firstHash, secondHash := []byte("scheduled one"), []byte("scheduled two")
	store.AddTransaction(firstHash, first, 0, 1)
	store.AddTransaction(secondHash, second, 0, 1)
	reserved, err := (&block.MiniBlockReserved{ExecutionType: block.Scheduled}).Marshal()
	require.NoError(t, err)
	body := &block.Body{MiniBlocks: block.MiniBlockSlice{
		&block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{firstHash, secondHash}, Reserved: reserved},
		&block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("ordinary nonscheduled")}},
	}}
	values, err := processor.computeScheduledTxsFromMe(body, true)
	require.NoError(t, err)
	require.Len(t, values, 2)
	require.Same(t, first, values[0].Tx)
	require.Same(t, second, values[1].Tx)
	require.Equal(t, firstHash, values[0].TxHash)
	require.Equal(t, secondHash, values[1].TxHash)
	require.Equal(t, uint32(0), values[0].SenderShardID)
	require.Equal(t, uint32(1), values[0].ReceiverShardID)
}

func TestQualSP218Z4BroadOrdinaryScheduledGasReadback(t *testing.T) {
	gas, err := NewGasComputation(&economicsmocks.EconomicsHandlerMock{}, &testscommon.TxTypeHandlerMock{}, enableEpochsHandlerMock.NewEnableEpochsHandlerStub())
	require.NoError(t, err)
	a, b := []byte("ordinary A"), []byte("ordinary B")
	gas.SetGasProvided(50, a)
	gas.SetGasProvidedAsScheduled(70, a)
	gas.SetGasProvidedAsScheduled(30, b)
	require.Equal(t, uint64(50), gas.GasProvided(a))
	require.Equal(t, uint64(70), gas.GasProvidedAsScheduled(a))
	require.Equal(t, uint64(30), gas.GasProvidedAsScheduled(b))
	require.Equal(t, uint64(100), gas.TotalGasProvidedAsScheduled())
}
