package coordinator

import (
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

type x46ProposalPreprocessor struct {
	*preprocMocks.PreProcessorMock
	pending bool
}

func (p *x46ProposalPreprocessor) EmergencyPendingForProposal([]data.TransactionHandler) (bool, error) {
	return p.pending, nil
}

// TEST ONLY readiness switch. The native coordinator must retain the exact
// metachain miniblock while its emergency witness is absent, then select it
// again after the final witness arrives.
func TestX46EmergencyPendingMiniBlockRetriedAfterFinalProof(t *testing.T) {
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
	ready := &x46ProposalPreprocessor{PreProcessorMock: &preprocMocks.PreProcessorMock{
		GetTransactionsAndRequestMissingForMiniBlockCalled: func(*block.MiniBlock) ([]data.TransactionHandler, int) {
			return nil, 0
		},
	}, pending: true}
	tc.preProcProposal.txPreProcessors[block.TxBlock] = ready
	added, pending, count, all, withheld, err := tc.CreateMbsCrossShardDstMe(td.hdr, nil)
	require.NoError(t, err)
	require.Empty(t, added)
	require.Empty(t, pending)
	require.Zero(t, count)
	require.False(t, all)
	require.True(t, withheld)
	ready.pending = false
	added, pending, count, all, withheld, err = tc.CreateMbsCrossShardDstMe(td.hdr, nil)
	require.NoError(t, err)
	require.Len(t, added, 1)
	require.Equal(t, td.mb1Info.Hash, added[0].Hash)
	require.Empty(t, pending)
	require.Equal(t, uint32(2), count)
	require.True(t, all)
	require.False(t, withheld)
}
