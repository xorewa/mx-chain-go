package transactionAPI

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	processmock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	poolmock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	dbmock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	statemock "github.com/multiversx/mx-chain-go/testscommon/state"
	storagemock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"

	"github.com/stretchr/testify/require"
)

func TestQualR50StdTransactionQueryUnavailable(t *testing.T) {
	unavailable := errors.New("ordinary history temporarily unavailable")
	args := createMockArgAPITransactionProcessor()
	args.ShardCoordinator = processmock.NewOneShardCoordinatorMock()
	args.HistoryRepository = &dbmock.HistoryRepositoryStub{IsEnabledCalled: func() bool { return false }}
	p, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	for _, pair := range [][2]string{{"00", "invalid"}, {"invalid", "00"}} {
		got, err := p.GetSCRsByTxHash(pair[0], pair[1])
		require.Error(t, err)
		require.Nil(t, got)
	}
	got, err := p.GetSCRsByTxHash("00", "01")
	require.ErrorIs(t, err, ErrDBLookExtensionIsNotEnabled)
	require.Nil(t, got)
	p.historyRepository = &dbmock.HistoryRepositoryStub{GetMiniblockMetadataByTxHashCalled: func([]byte) (*dblookupext.MiniblockMetadata, error) { return nil, unavailable }}
	got, err = p.GetSCRsByTxHash("00", "01")
	require.ErrorIs(t, err, unavailable)
	require.Nil(t, got)

	// Address conversion and empty-pool queries never manufacture entries.
	sender, err := p.GetTransactionsPoolForSender("invalid", "nonce")
	require.Error(t, err)
	require.Nil(t, sender)
	nonce, err := p.GetLastPoolNonceForSender("invalid")
	require.Error(t, err)
	require.Zero(t, nonce)
	gaps, err := p.GetTransactionsPoolNonceGapsForSender("invalid", 1)
	require.Error(t, err)
	require.Nil(t, gaps)
	virtual, err := p.GetVirtualNonce("invalid")
	require.Error(t, err)
	require.Nil(t, virtual)
	p.dataPool = &poolmock.PoolsHolderStub{TransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier {
		return &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher { return nil }}
	}}
	sender, err = p.GetTransactionsPoolForSender("0102", "nonce")
	require.NoError(t, err)
	require.Empty(t, sender.Transactions)
	nonce, err = p.GetLastPoolNonceForSender("0102")
	require.ErrorIs(t, err, ErrCannotRetrieveTransactions)
	require.Zero(t, nonce)
	gaps, err = p.GetTransactionsPoolNonceGapsForSender("0102", 1)
	require.NoError(t, err)
	require.Equal(t, "0102", gaps.Sender)
	require.Empty(t, gaps.Gaps)
	virtual, err = p.GetVirtualNonce("0102")
	require.ErrorIs(t, err, ErrCouldNotCastToTxCache)
	require.Nil(t, virtual)
	require.False(t, p.IsInterfaceNil())
	var nilProcessor *apiTransactionProcessor
	require.True(t, nilProcessor.IsInterfaceNil())
}

func TestQualR50StdTransactionReadbackDependencies(t *testing.T) {
	unavailable := errors.New("ordinary storage unavailable")
	p, err := NewAPITransactionProcessor(createMockArgAPITransactionProcessor())
	require.NoError(t, err)
	for _, unit := range []dataRetriever.UnitType{dataRetriever.TransactionUnit, dataRetriever.RewardTransactionUnit, dataRetriever.UnsignedTransactionUnit} {
		p.storageService = &storagemock.ChainStorerStub{GetStorerCalled: func(u dataRetriever.UnitType) (storage.Storer, error) {
			if u == unit {
				return nil, unavailable
			}
			return &storagemock.StorerStub{GetFromEpochCalled: func([]byte, uint32) ([]byte, error) { return nil, storage.ErrKeyNotFound }}, nil
		}}
		b, kind, ok := p.getTxBytesFromStorageByEpoch([]byte("ordinary"), 4)
		require.False(t, ok)
		require.Nil(t, b)
		require.Equal(t, transaction.TxTypeInvalid, kind)
	}
	p.roundExclusionHandler = nil
	require.False(t, p.isRoundExcluded(17))
	invalid := p.castObjToTransaction(&transaction.Transaction{Value: big.NewInt(11)}, transaction.TxTypeInvalid)
	require.Equal(t, "11", invalid.Value)
	require.Equal(t, string(transaction.TxTypeInvalid), invalid.Type)
	missing := p.castObjToTransaction(struct{}{}, transaction.TxType("unknown"))
	require.Equal(t, string(transaction.TxTypeInvalid), missing.Type)
	require.Nil(t, missing.Tx)

	// An ordinary transaction simulation reports unavailable local trie storage.
	chain := &testscommon.ChainHandlerStub{}
	accounts := &statemock.AccountsStub{}
	res, err := p.GetSelectedTransactions(nil, chain, accounts)
	require.Error(t, err)
	require.Nil(t, res)
	chain.GetCurrentBlockHeaderCalled = func() data.HeaderHandler { return &block.Header{Epoch: 2} }
	chain.GetCurrentBlockRootHashCalled = func() []byte { return []byte("root") }
	accounts.RecreateTrieCalled = func(holder common.RootHashHolder) error { return unavailable }
	res, err = p.GetSelectedTransactions(nil, chain, accounts)
	require.ErrorIs(t, err, unavailable)
	require.Nil(t, res)
}

func TestQualR50StdOrdinaryPoolDisplay(t *testing.T) {
	args := createMockArgAPITransactionProcessor()
	args.ShardCoordinator = processmock.NewOneShardCoordinatorMock()
	p, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	// A normal pool snapshot can lose a cache entry between enumerating and reading.
	gone := &testscommon.ShardedDataStub{
		KeysCalled:            func() [][]byte { return [][]byte{[]byte("expired")} },
		SearchFirstDataCalled: func(key []byte) (interface{}, bool) { require.Equal(t, []byte("expired"), key); return nil, false },
	}
	p.dataPool = &poolmock.PoolsHolderStub{
		TransactionsCalled:         func() dataRetriever.ShardedDataCacherNotifier { return gone },
		RewardTransactionsCalled:   func() dataRetriever.ShardedDataCacherNotifier { return gone },
		UnsignedTransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier { return gone },
	}
	got, err := p.GetTransactionsPool("hash,value")
	require.NoError(t, err)
	for _, group := range [][]common.Transaction{got.RegularTransactions, got.Rewards, got.SmartContractResults} {
		require.Len(t, group, 1)
		require.Empty(t, group[0].TxFields)
	}
	// Native DTO presentation preserves supplied optional metadata without executing anything.
	ordinary := &transaction.Transaction{Nonce: 4, Value: big.NewInt(7), SndAddr: []byte("alice"), RcvAddr: []byte("bob"), GuardianAddr: []byte("guardian"), GuardianSignature: []byte("fixture-g"), RelayerAddr: []byte("relayer"), RelayerSignature: []byte("fixture-r"), Signature: []byte("fixture-s")}
	fields := p.getFieldGettersForTx(&txcache.WrappedTransaction{Tx: ordinary, TxHash: []byte("ordinary")}, transaction.TxTypeNormal)
	require.Equal(t, "677561726469616e", fields[guardianField])
	require.Equal(t, "666978747572652d67", fields[guardianSignatureField])
	require.Equal(t, "72656c61796572", fields[relayerField])
	require.Equal(t, "666978747572652d72", fields[relayerSignatureField])
	require.Equal(t, "666978747572652d73", fields[signatureField])
	require.Equal(t, "7", fields[valueField])
}
