package coordinator

import (
	"errors"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	"github.com/stretchr/testify/require"
)

type x64R50ProposalRefusal struct {
	*preprocMocks.PreProcessorMock
	cause error
	calls int
}

func (p *x64R50ProposalRefusal) EmergencyPendingForProposal([]data.TransactionHandler) (bool, error) {
	p.calls++
	return false, p.cause
}

func TestQualX64R50ProposalPropagatesEmergencyReadinessFailure(t *testing.T) {
	ph := dataRetrieverMock.NewPoolsHolderMock()
	tc, err := createMockTransactionCoordinatorForProposalTests(ph)
	require.NoError(t, err)
	td := createHeaderWithMiniBlocksAndTransactions()
	tc.dataPool = &dataRetrieverMock.PoolsHolderStub{TransactionsCalled: ph.Transactions,
		PostProcessTransactionsCalled: ph.PostProcessTransactions, MiniBlocksCalled: func() storage.Cacher {
			return &cache.CacherStub{PeekCalled: func(key []byte) (interface{}, bool) {
				if reflect.DeepEqual(key, td.mb1Info.Hash) {
					return td.mb1Info.Miniblock, true
				}
				return nil, false
			}}
		}}
	tc.blockDataRequesterProposal = &preprocMocks.BlockDataRequesterStub{
		GetFinalCrossMiniBlockInfoAndRequestMissingCalled: func(data.HeaderHandler) []*data.MiniBlockInfo {
			return td.miniBlockInfos[:1]
		},
	}
	cause := errors.New("native emergency readiness unavailable")
	ready := &x64R50ProposalRefusal{PreProcessorMock: &preprocMocks.PreProcessorMock{
		GetTransactionsAndRequestMissingForMiniBlockCalled: func(*block.MiniBlock) ([]data.TransactionHandler, int) { return nil, 0 },
	}, cause: cause}
	tc.preProcProposal.txPreProcessors[block.TxBlock] = ready
	added, pending, count, all, withheld, err := tc.CreateMbsCrossShardDstMe(td.hdr, nil)
	require.ErrorIs(t, err, cause)
	require.Empty(t, added)
	require.Empty(t, pending)
	require.Zero(t, count)
	require.False(t, all)
	require.False(t, withheld)
	require.Equal(t, 1, ready.calls)
}
