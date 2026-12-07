package coordinator

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardCoordinatorMissingDependencies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ArgTransactionCoordinator)
		want   error
	}{
		{"transactions pool", func(a *ArgTransactionCoordinator) {
			a.DataPool = &dataRetrieverMock.PoolsHolderStub{PostProcessTransactionsCalled: func() storage.Cacher { return &cache.CacherStub{} }, TransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier { return nil }}
		}, process.ErrNilTxDataPool},
		{"reward pool", func(a *ArgTransactionCoordinator) {
			a.DataPool = &dataRetrieverMock.PoolsHolderStub{PostProcessTransactionsCalled: func() storage.Cacher { return &cache.CacherStub{} }, RewardTransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier { return nil }}
		}, process.ErrNilRewardTxDataPool},
		{"validator pool", func(a *ArgTransactionCoordinator) {
			a.DataPool = &dataRetrieverMock.PoolsHolderStub{PostProcessTransactionsCalled: func() storage.Cacher { return &cache.CacherStub{} }, ValidatorsInfoCalled: func() dataRetriever.ShardedDataCacherNotifier { return nil }}
		}, process.ErrNilValidatorInfoPool},
		{"proposal preprocessor", func(a *ArgTransactionCoordinator) { a.PreProcessorsProposal = nil }, process.ErrNilPreProcessorsContainer},
		{"rounds handler", func(a *ArgTransactionCoordinator) { a.EnableRoundsHandler = nil }, process.ErrNilEnableRoundsHandler},
		{"execution order", func(a *ArgTransactionCoordinator) { a.TxExecutionOrderHandler = nil }, process.ErrNilTxExecutionOrderHandler},
		{"proposal requester", func(a *ArgTransactionCoordinator) { a.BlockDataRequesterProposal = nil }, process.ErrNilBlockDataRequester},
		{"AOT selector", func(a *ArgTransactionCoordinator) { a.AOTSelector = nil }, process.ErrNilAOTSelector},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockTransactionCoordinatorArguments()
			tc.change(&args)
			c, err := NewTransactionCoordinator(args)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, c)
		})
	}
}

func TestDep2StandardCoordinatorBroadcastReadUnavailable(t *testing.T) {
	mb := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("first"), []byte("second"), []byte("third")}}
	for _, tc := range []struct {
		name       string
		found      bool
		value      interface{}
		marshalErr bool
	}{
		{"second missing", false, nil, false},
		{"second wrong type", true, "not a transaction", false},
		{"second marshal unavailable", true, &transaction.Transaction{Nonce: 2}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queried := [][]byte{}
			pool := &testscommon.ShardedDataStub{SearchFirstDataCalled: func(key []byte) (interface{}, bool) {
				queried = append(queried, key)
				if string(key) == "first" {
					return &transaction.Transaction{Nonce: 1}, true
				}
				return tc.value, tc.found
			}}
			c := &transactionCoordinator{marshalizer: &marshallerMock.MarshalizerStub{MarshalCalled: func(v interface{}) ([]byte, error) {
				tx := v.(*transaction.Transaction)
				if tx.Nonce == 2 && tc.marshalErr {
					return nil, errors.New("encoding unavailable")
				}
				return []byte{byte(tx.Nonce)}, nil
			}}}
			out := map[string][][]byte{}
			c.appendTransactionsFromPoolForMiniBlock(pool, mb, "ordinary", out, func([]byte) bool { return false })
			require.Equal(t, [][]byte{[]byte("first"), []byte("second")}, queried)
			require.Equal(t, map[string][][]byte{"ordinary": {{1}}}, out)
		})
	}
}

func TestDep2StandardCoordinatorPoolRemovalFault(t *testing.T) {
	failure := errors.New("pool removal unavailable")
	txMB := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("ordinary")}}
	rewardMB := &block.MiniBlock{Type: block.RewardsBlock}
	var observed *block.Body
	pool := &cache.CacherStub{}
	c := &transactionCoordinator{
		preProcExecution: &preProcData{txPreProcessors: map[block.Type]process.PreProcessor{block.TxBlock: &preprocMocks.PreProcessorMock{RemoveBlockDataFromPoolsCalled: func(b *block.Body, p storage.Cacher) error {
			observed = b
			return failure
		}}}},
		dataPool: &dataRetrieverMock.PoolsHolderStub{MiniBlocksCalled: func() storage.Cacher { return pool }},
	}
	require.ErrorIs(t, c.RemoveBlockDataFromPool(&block.Body{MiniBlocks: []*block.MiniBlock{txMB, rewardMB}}), failure)
	require.Equal(t, &block.Body{MiniBlocks: []*block.MiniBlock{txMB}}, observed)
}
