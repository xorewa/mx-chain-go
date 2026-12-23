package block_test

import (
	"errors"
	"sync"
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

// triggerCalls records the epoch start trigger calls of one commit
type triggerCalls struct {
	mut                   sync.Mutex
	setProcessed          []data.HeaderHandler
	revertedTo            []data.HeaderHandler
	epochChangeProposed   []bool
	revertStateToBlockErr error
}

func (tc *triggerCalls) stub() *mock.EpochStartTriggerStub {
	return &mock.EpochStartTriggerStub{
		MetaEpochCalled: func() uint32 {
			return 3
		},
		EpochCalled: func() uint32 {
			return 3
		},
		SetProcessedCalled: func(header data.HeaderHandler, _ data.BodyHandler) {
			tc.mut.Lock()
			tc.setProcessed = append(tc.setProcessed, header)
			tc.mut.Unlock()
		},
		RevertStateToBlockCalled: func(header data.HeaderHandler) error {
			tc.mut.Lock()
			tc.revertedTo = append(tc.revertedTo, header)
			tc.mut.Unlock()
			return tc.revertStateToBlockErr
		},
		SetEpochChangeProposedCalled: func(value bool) {
			tc.mut.Lock()
			tc.epochChangeProposed = append(tc.epochChangeProposed, value)
			tc.mut.Unlock()
		},
	}
}

func commitFailureDataPool(c *v3CommitFailureChain) dataRetriever.PoolsHolder {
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
	// the executed n-1 produced no miniblocks: the epoch-start body of the trigger is empty
	executedMiniBlocks := cache.NewCacherStub()
	executedMiniBlocks.GetCalled = func(key []byte) (interface{}, bool) {
		return []*block.MiniBlock{}, true
	}
	dataPool.ExecutedMiniBlocksCalled = func() storage.Cacher {
		return executedMiniBlocks
	}

	return dataPool
}

func commitFailureStore(t *testing.T) dataRetriever.StorageService {
	store := initStore()
	store.AddStorer(dataRetriever.ExecutionResultsUnit, createExecutionResultsStorerWithoutEpoch(t, 7))
	return store
}

// The commit of an epoch-start block runs the epoch start trigger before it saves the execution
// results. When the save fails, the trigger must be put back behind the epoch-start block, as the
// roll back of that block does, so that the epoch start is processed again on retry.
func TestShardProcessor_CommitBlockV3FailedEpochStartSaveRevertsTheTrigger(t *testing.T) {
	t.Parallel()

	for _, isEpochStart := range []bool{true, false} {
		isEpochStart := isEpochStart
		name := "epoch-start block"
		if !isEpochStart {
			name = "block inside the epoch"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChainWithLastHeader(t, 0, func(header data.HeaderHandler) {
				if isEpochStart {
					require.NoError(t, header.(*block.HeaderV3).SetEpochStartMetaHash([]byte("epoch-start-meta-hash")))
				}
			})
			failedHeader := c.headers[2]
			require.Equal(t, isEpochStart, failedHeader.IsStartOfEpochBlock())
			calls := &triggerCalls{}

			coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
			coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
			coreComponents.Hash = sha256.NewSha256()
			dataComponents.BlockChain = c.blockChain
			dataComponents.Storage = commitFailureStore(t)
			dataComponents.DataPool = commitFailureDataPool(c)
			arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
			arguments.ExecutionManager = c.execManager
			arguments.ExecutionResultsVerifier = c.verifier
			arguments.ForkDetector = &mock.ForkDetectorMock{}
			arguments.EpochStartTrigger = calls.stub()
			arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
			sp, err := blproc.NewShardProcessor(arguments)
			require.NoError(t, err)

			err = sp.CommitBlock(failedHeader, &block.Body{})
			require.ErrorContains(t, err, "persister for epoch 2 not found")

			calls.mut.Lock()
			defer calls.mut.Unlock()
			if !isEpochStart {
				require.Empty(t, calls.setProcessed)
				require.Empty(t, calls.revertedTo, "a block inside the epoch does not touch the trigger")
				return
			}
			require.Equal(t, []data.HeaderHandler{failedHeader}, calls.setProcessed)
			require.Equal(t, []data.HeaderHandler{c.headers[1]}, calls.revertedTo, "the trigger goes back behind the epoch-start block")
			require.Equal(t, c.hashes[1], c.blockChain.GetCurrentBlockHeaderHash())
		})
	}
}

func TestMetaProcessor_CommitBlockV3FailedEpochStartSaveRevertsTheTrigger(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                        string
		change                      func(header *block.MetaBlockV3)
		expectedEpochChangeProposed []bool
		expectedRevertedToPrevious  bool
	}{
		{
			name: "epoch-start block",
			change: func(header *block.MetaBlockV3) {
				header.EpochStart.LastFinalizedHeaders = []block.EpochStartShardData{{ShardID: 0, Nonce: 1}}
			},
			// cleared by the commit, set again by the revert
			expectedEpochChangeProposed: []bool{false, true},
			expectedRevertedToPrevious:  true,
		},
		{
			name: "block proposing the epoch change",
			change: func(header *block.MetaBlockV3) {
				header.EpochChangeProposed = true
			},
			expectedEpochChangeProposed: []bool{true, false},
		},
		{
			name:                        "block inside the epoch",
			change:                      func(header *block.MetaBlockV3) {},
			expectedEpochChangeProposed: nil,
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChainWithLastHeader(t, core.MetachainShardId, func(header data.HeaderHandler) {
				tc.change(header.(*block.MetaBlockV3))
			})
			failedHeader := c.headers[2]
			calls := &triggerCalls{}

			coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
			coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
			coreComponents.Hash = sha256.NewSha256()
			dataComponents.BlockChain = c.blockChain
			dataComponents.Storage = commitFailureStore(t)
			dataComponents.DataPool = commitFailureDataPool(c)
			arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
			arguments.ExecutionManager = c.execManager
			arguments.ExecutionResultsVerifier = c.verifier
			arguments.ForkDetector = &mock.ForkDetectorMock{}
			arguments.EpochStartTrigger = calls.stub()
			arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
			mp, err := blproc.NewMetaProcessor(arguments)
			require.NoError(t, err)

			err = mp.CommitBlock(failedHeader, &block.Body{})
			require.ErrorContains(t, err, "persister for epoch 2 not found")

			calls.mut.Lock()
			defer calls.mut.Unlock()
			require.Equal(t, tc.expectedEpochChangeProposed, calls.epochChangeProposed)
			if tc.expectedRevertedToPrevious {
				require.Equal(t, []data.HeaderHandler{failedHeader}, calls.setProcessed)
				require.Equal(t, []data.HeaderHandler{c.headers[1]}, calls.revertedTo, "the trigger goes back behind the epoch-start block")
			} else {
				require.Empty(t, calls.revertedTo)
			}
			require.Equal(t, c.hashes[1], c.blockChain.GetCurrentBlockHeaderHash())
		})
	}
}

func TestRevertEpochStartTriggerOnCommit_PreviousHeaderAndRevertError(t *testing.T) {
	t.Parallel()

	epochStartShard := &block.HeaderV3{Nonce: 385, Epoch: 3, EpochStartMetaHash: []byte("meta")}
	epochStartMeta := &block.MetaBlockV3{Nonce: 385, Epoch: 3, EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{}}}}
	prevShard := &block.HeaderV3{Nonce: 384, Epoch: 2}
	prevMeta := &block.MetaBlockV3{Nonce: 384, Epoch: 2}

	t.Run("shard", func(t *testing.T) {
		t.Parallel()

		calls := &triggerCalls{revertStateToBlockErr: errors.New("revert failed")}
		coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
		arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
		arguments.EpochStartTrigger = calls.stub()
		sp, err := blproc.NewShardProcessor(arguments)
		require.NoError(t, err)

		sp.RevertEpochStartTriggerOnCommit(epochStartShard, nil)
		require.Empty(t, calls.revertedTo, "nothing to revert to without a previous header")

		// a failing revert is logged
		sp.RevertEpochStartTriggerOnCommit(epochStartShard, prevShard)
		require.Equal(t, []data.HeaderHandler{prevShard}, calls.revertedTo)
	})

	t.Run("metachain", func(t *testing.T) {
		t.Parallel()

		calls := &triggerCalls{revertStateToBlockErr: errors.New("revert failed")}
		coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
		arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
		arguments.EpochStartTrigger = calls.stub()
		mp, err := blproc.NewMetaProcessor(arguments)
		require.NoError(t, err)

		mp.RevertEpochStartTriggerOnCommit(epochStartMeta, nil)
		require.Empty(t, calls.revertedTo, "nothing to revert to without a previous header")
		require.Equal(t, []bool{true}, calls.epochChangeProposed)

		// a failing revert is logged and the epoch change stays proposed
		mp.RevertEpochStartTriggerOnCommit(epochStartMeta, prevMeta)
		require.Equal(t, []data.HeaderHandler{prevMeta}, calls.revertedTo)
		require.Equal(t, []bool{true, true}, calls.epochChangeProposed)
	})
}
