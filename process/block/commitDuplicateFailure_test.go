package block_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
)

// The metachain counterpart of the C7 audit test: a second V3 CommitBlock of the header at the chain
// tip fails its validity check, and its deferred revert must leave the confirmation made by the
// commit that succeeded, else the next header no longer verifies against the tracker
func TestMetaProcessor_DuplicateCommitOfCommittedHeaderKeepsTrackerAtTip(t *testing.T) {
	t.Parallel()

	c := createV3CommitFailureChain(t, core.MetachainShardId)
	header := c.headers[2]

	coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
	coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
	coreComponents.Hash = sha256.NewSha256()
	dataComponents.BlockChain = c.blockChain
	store := initStore()
	store.AddStorer(dataRetriever.ExecutionResultsUnit, createExecutionResultsStorerWithoutEpoch(t, 2))
	dataComponents.Storage = store
	dataPool := initDataPool()
	headersPool := &mock.HeadersCacherStub{
		GetHeaderByHashCalled: func(hash []byte) (data.HeaderHandler, error) {
			for i, h := range c.hashes {
				if string(h) == string(hash) {
					return c.headers[i], nil
				}
			}
			return nil, storage.ErrKeyNotFound
		},
	}
	dataPool.HeadersCalled = func() dataRetriever.HeadersPool {
		return headersPool
	}
	postProcessTxs := cache.NewCacherStub()
	postProcessTxs.GetCalled = func(key []byte) (interface{}, bool) {
		return map[block.Type]map[string]data.TransactionHandler{}, true
	}
	dataPool.PostProcessTransactionsCalled = func() storage.Cacher {
		return postProcessTxs
	}
	dataComponents.DataPool = dataPool

	arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.ExecutionManager = c.execManager
	arguments.ExecutionResultsVerifier = c.verifier
	arguments.ForkDetector = &mock.ForkDetectorMock{}
	arguments.BootStorer = (&commitFailureObservations{}).bootStorer()
	arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
	mp, err := blproc.NewMetaProcessor(arguments)
	require.NoError(t, err)

	require.NoError(t, mp.CommitBlock(header, &block.Body{}))
	require.Equal(t, c.hashes[2], c.blockChain.GetCurrentBlockHeaderHash())

	err = mp.CommitBlock(header, &block.Body{})
	require.Error(t, err)
	require.Equal(t, c.hashes[2], c.blockChain.GetCurrentBlockHeaderHash(), "the chain tip stays n")

	lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	require.Equal(t, uint64(384), lastNotarized.GetHeaderNonce(),
		"the tracker must keep the result of n-1 notarized: n, the chain tip, confirmed it")
	require.Equal(t, []uint64{385}, pendingNonces(t, c.execManager),
		"the result of n-1 must not be pending again, the result of n, executed, stays pending")
	require.Equal(t, uint64(385), c.blockChain.GetLastExecutedBlockHeader().GetNonce(), "header n stays executed")
}
