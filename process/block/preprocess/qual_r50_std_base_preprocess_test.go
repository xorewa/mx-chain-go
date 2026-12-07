package preprocess

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestQualR50StdOrdinaryBlockReadbackErrors(t *testing.T) {
	p := &basePreProcess{marshalizer: &marshal.GogoProtoMarshalizer{}}
	transactions := &txsForBlock{txHashAndInfo: make(map[string]*process.TxInfo)}
	ordinary := &transaction.Transaction{Nonce: 9, Value: big.NewInt(4)}
	transactions.AddTransaction([]byte("present"), ordinary, 0, 0)
	hashes := [][]byte{[]byte("missing"), []byte("present")}
	got, err := p.createMarshalledData(hashes, nil)
	require.ErrorIs(t, err, process.ErrNilTxsForBlockHandler)
	require.Nil(t, got)
	got, err = p.createMarshalledData(hashes, transactions)
	require.NoError(t, err)
	require.Len(t, got, 1)
	decoded := &transaction.Transaction{}
	require.NoError(t, p.marshalizer.Unmarshal(decoded, got[0]))
	require.Equal(t, ordinary, decoded)
	p.marshalizer = marshallerMock.MarshalizerMock{Fail: true}
	got, err = p.createMarshalledData(hashes, transactions)
	require.ErrorIs(t, err, process.ErrMarshalWithoutSuccess)
	require.Nil(t, got)
	puts := 0
	store := &storageMock.ChainStorerStub{PutCalled: func(unit dataRetriever.UnitType, key, value []byte) error {
		puts++
		require.Equal(t, dataRetriever.TransactionUnit, unit)
		require.Equal(t, []byte("present"), key)
		tx := &transaction.Transaction{}
		require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(tx, value))
		require.Equal(t, ordinary, tx)
		return errors.New("ordinary store temporarily unavailable")
	}}
	p.saveTxsToStorage(hashes, nil, store, dataRetriever.TransactionUnit)
	p.saveTransactionToStorage(hashes[1], nil, store, dataRetriever.TransactionUnit)
	p.saveTxsToStorage(hashes, transactions, store, dataRetriever.TransactionUnit)
	require.Zero(t, puts)
	p.marshalizer = &marshal.GogoProtoMarshalizer{}
	p.saveTxsToStorage(hashes, transactions, store, dataRetriever.TransactionUnit)
	require.Equal(t, 1, puts)
	p.baseReceivedTransaction(hashes[1], ordinary, nil)
	require.Zero(t, p.computeExistingAndRequestMissing(&block.Body{}, nil, nil, nil, nil))
	info, ok := transactions.GetTxInfoByHash(hashes[1])
	require.True(t, ok)
	require.Equal(t, ordinary, info.Tx)
}

func TestQualR50StdOrdinaryPoolAndBlockSize(t *testing.T) {
	p := &basePreProcess{marshalizer: marshallerMock.MarshalizerMock{Fail: true}, hasher: &hashingMocks.HasherMock{}}
	selectTx := func(kind block.Type) bool { return kind == block.TxBlock }
	body := &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.TxBlock}}}
	require.ErrorIs(t, p.removeBlockDataFromPools(body, nil, nil, selectTx), process.ErrNilTransactionPool)
	require.ErrorIs(t, p.removeMiniBlocksFromPools(nil, &cache.CacherStub{}, selectTx), process.ErrNilTxBlockBody)
	require.ErrorIs(t, p.removeMiniBlocksFromPools(body, nil, selectTx), process.ErrNilMiniBlockPool)
	require.ErrorIs(t, p.removeMiniBlocksFromPools(body, &cache.CacherStub{}, selectTx), marshallerMock.ErrMockMarshalizer)

	called := 0
	p.blockSizeComputation = &testscommon.BlockSizeComputationStub{IsMaxBlockSizeReachedCalled: func(m, t int) bool { called++; return m == 2 && t == 3 }}
	p.enableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(core.EnableEpochFlag) bool { return false }}
	p.enableRoundsHandler = testscommon.NewEnableRoundsHandlerStub(common.SupernovaRoundFlag)
	require.True(t, p.isMaxBlockSizeReached(2, 3))
	require.Equal(t, 1, called)
	p.enableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(f core.EnableEpochFlag) bool { return f == common.SupernovaFlag }}
	require.False(t, p.isMaxBlockSizeReached(2, 3))
	require.Equal(t, 1, called)
}
