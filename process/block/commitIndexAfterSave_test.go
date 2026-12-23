package block_test

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	processOutport "github.com/multiversx/mx-chain-go/outport/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/outport"
)

// failFirstPutStorer is the execution results storer of a node that misses the persister of the
// result epoch at the first save and has it on the retry: both answers come from real pruning storers
type failFirstPutStorer struct {
	storage.Storer
	mut     sync.Mutex
	missing storage.Storer
	failed  bool
}

func (s *failFirstPutStorer) PutInEpoch(key, data []byte, epoch uint32) error {
	s.mut.Lock()
	failNow := !s.failed
	s.failed = true
	s.mut.Unlock()
	if failNow {
		return s.missing.PutInEpoch(key, data, epoch)
	}

	return s.Storer.PutInEpoch(key, data, epoch)
}

type indexAndHistoryCalls struct {
	mut      sync.Mutex
	indexed  map[string]int
	recorded map[string]int
}

func newIndexAndHistoryCalls() *indexAndHistoryCalls {
	return &indexAndHistoryCalls{indexed: make(map[string]int), recorded: make(map[string]int)}
}

func (c *indexAndHistoryCalls) counts(hash []byte) (int, int) {
	c.mut.Lock()
	defer c.mut.Unlock()

	return c.indexed[string(hash)], c.recorded[string(hash)]
}

func (c *indexAndHistoryCalls) outportDataProvider() *outport.OutportDataProviderStub {
	return &outport.OutportDataProviderStub{
		PrepareOutportSaveBlockDataCalled: func(arg processOutport.ArgPrepareOutportSaveBlockData) (*outportcore.OutportBlockWithHeaderAndBody, error) {
			c.mut.Lock()
			c.indexed[string(arg.HeaderHash)]++
			c.mut.Unlock()
			// the count is what this test checks: the outport drivers get nothing further
			return nil, errors.New("not indexed in this test")
		},
	}
}

func (c *indexAndHistoryCalls) historyRepository() *dblookupext.HistoryRepositoryStub {
	return &dblookupext.HistoryRepositoryStub{
		RecordBlockCalled: func(blockHeaderHash []byte, _ data.HeaderHandler, _ data.BodyHandler, _ map[string]data.TransactionHandler,
			_ map[string]data.TransactionHandler, _ []*block.MiniBlock, _ []data.LogDataHandler) error {
			c.mut.Lock()
			c.recorded[string(blockHeaderHash)]++
			c.mut.Unlock()
			return nil
		},
	}
}

// A V3 commit that fails after the execution result save started is retried: the block must reach the
// outport and the history repository once, from the commit that succeeds, never from the failed one
func TestCommitBlockV3FailedSaveIndexesAndRecordsTheBlockOnce(t *testing.T) {
	t.Parallel()

	failures := []struct {
		name        string
		saveFails   bool
		expectedErr string
	}{
		// the live failure: no persister for the epoch of the result
		{name: "execution result save fails", saveFails: true, expectedErr: "persister for epoch 2 not found"},
		// the save succeeds, then the transaction pool fails to drop the executed block
		{name: "transaction pool update fails after the save", expectedErr: "tx pool failure"},
	}
	for _, shardID := range []uint32{0, core.MetachainShardId} {
		for _, failure := range failures {
			shardID, failure := shardID, failure
			name := "shard"
			if shardID == core.MetachainShardId {
				name = "metachain"
			}
			t.Run(name+" "+failure.name, func(t *testing.T) {
				t.Parallel()

				c := createV3CommitFailureChain(t, shardID)
				header := c.headers[2]
				calls := newIndexAndHistoryCalls()

				var coreComponents *mock.CoreComponentsMock
				var dataComponents *mock.DataComponentsMock
				var bootstrapComponents *mock.BootstrapComponentsMock
				var statusComponents *mock.StatusComponentsMock
				if shardID == core.MetachainShardId {
					coreComponents, dataComponents, bootstrapComponents, statusComponents = createMockComponentHolders()
				} else {
					coreComponents, dataComponents, bootstrapComponents, statusComponents = createComponentHolderMocks()
				}
				coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
				coreComponents.Hash = sha256.NewSha256()
				dataComponents.BlockChain = c.blockChain
				store := initStore()
				executionResults := createExecutionResultsStorerWithoutEpoch(t, 2)
				if failure.saveFails {
					executionResults = &failFirstPutStorer{
						Storer:  executionResults,
						missing: createExecutionResultsStorerWithoutEpoch(t, 7),
					}
				}
				store.AddStorer(dataRetriever.ExecutionResultsUnit, executionResults)
				dataComponents.Storage = store
				dataPool := commitFailureDataPool(c)
				poolFailed := failure.saveFails
				dataPool.Transactions().(*testscommon.ShardedDataCacheNotifierMock).OnExecutedBlockCalled = func(blockHeader data.HeaderHandler, rootHash []byte) error {
					// the commit of n drops the executed n-1; the processor constructor drops the genesis block
					if !poolFailed && blockHeader.GetNonce() == 384 {
						poolFailed = true
						return errors.New("tx pool failure")
					}
					return nil
				}
				dataComponents.DataPool = dataPool
				statusComponents.Outport = &outport.OutportStub{
					HasDriversCalled: func() bool {
						return true
					},
				}

				var commit func() error
				if shardID == core.MetachainShardId {
					arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
					arguments.ExecutionManager = c.execManager
					arguments.ExecutionResultsVerifier = c.verifier
					arguments.ForkDetector = &mock.ForkDetectorMock{}
					arguments.BootStorer = (&commitFailureObservations{}).bootStorer()
					arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
					arguments.OutportDataProvider = calls.outportDataProvider()
					arguments.HistoryRepository = calls.historyRepository()
					mp, err := blproc.NewMetaProcessor(arguments)
					require.NoError(t, err)
					commit = func() error { return mp.CommitBlock(header, &block.Body{}) }
				} else {
					arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
					arguments.ExecutionManager = c.execManager
					arguments.ExecutionResultsVerifier = c.verifier
					arguments.ForkDetector = &mock.ForkDetectorMock{}
					arguments.BootStorer = (&commitFailureObservations{}).bootStorer()
					arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
					arguments.OutportDataProvider = calls.outportDataProvider()
					arguments.HistoryRepository = calls.historyRepository()
					sp, err := blproc.NewShardProcessor(arguments)
					require.NoError(t, err)
					commit = func() error { return sp.CommitBlock(header, &block.Body{}) }
				}

				err := commit()
				require.Error(t, err)
				require.True(t, strings.Contains(err.Error(), failure.expectedErr), "unexpected commit error: %v", err)
				require.Equal(t, c.hashes[1], c.blockChain.GetCurrentBlockHeaderHash(), "the head goes back to n-1")
				indexed, recorded := calls.counts(c.hashes[2])
				require.Zero(t, indexed, "the failed commit must not index the block")
				require.Zero(t, recorded, "the failed commit must not record the block in the history")

				require.NoError(t, commit(), "the retry commits the block")
				require.Equal(t, c.hashes[2], c.blockChain.GetCurrentBlockHeaderHash())
				indexed, recorded = calls.counts(c.hashes[2])
				require.Equal(t, 1, indexed, "the block is indexed once")
				require.Equal(t, 1, recorded, "the block is recorded in the history once")
			})
		}
	}
}
