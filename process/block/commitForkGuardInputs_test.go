package block_test

import (
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

// headMovingChain lets a commit set a new head right after the first read of the head, as a
// commit in flight can between two separate reads of the head and of its hash
type headMovingChain struct {
	data.ChainHandler
	mut      sync.Mutex
	moveHead func()
	moved    bool
}

func (hmc *headMovingChain) moveHeadOnce() {
	hmc.mut.Lock()
	move := !hmc.moved && hmc.moveHead != nil
	hmc.moved = hmc.moved || move
	hmc.mut.Unlock()
	if move {
		hmc.moveHead()
	}
}

func (hmc *headMovingChain) GetCurrentBlockHeader() data.HeaderHandler {
	header := hmc.ChainHandler.GetCurrentBlockHeader()
	hmc.moveHeadOnce()

	return header
}

func (hmc *headMovingChain) GetCurrentBlockHeaderAndHash() (data.HeaderHandler, []byte) {
	header, hash := hmc.ChainHandler.GetCurrentBlockHeaderAndHash()
	hmc.moveHeadOnce()

	return header, hash
}

// The head n-1 is added again for execution, as the backfill re-adds the committed chain, while a
// commit of n sets the head. Read in two steps, the head n-1 is paired with the hash of n and the
// committed n-1 is refused as a fork of itself. Read in one step it is accepted, as before.
func TestCommitBlockV3CommittedHeaderAddedWhileTheHeadMovesIsAccepted(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			chain := &headMovingChain{ChainHandler: c.blockChain}
			chain.moveHead = func() {
				require.NoError(t, c.blockChain.SetCurrentBlockHeaderAndHash(c.hashes[2], c.headers[2]))
			}
			shardCoordinator := mock.NewMultiShardsCoordinatorMock(3)
			shardCoordinator.CurrentShard = shardID
			execManager, err := executionManager.NewExecutionManager(executionManager.ArgsExecutionManager{
				BlocksCache:             c.headersCache,
				ExecutionResultsTracker: c.tracker,
				BlockChain:              chain,
				Headers:                 c.headersPool,
				PostProcessTransactions: initDataPool().PostProcessTransactions(),
				ExecutedMiniBlocks:      initDataPool().ExecutedMiniBlocks(),
				StorageService:          initStore(),
				Marshaller:              &marshal.GogoProtoMarshalizer{},
				ShardCoordinator:        shardCoordinator,
			})
			require.NoError(t, err)
			require.NoError(t, execManager.SetHeadersExecutor(&processMocks.HeadersExecutorMock{}))

			err = execManager.AddPairForExecution(cache.HeaderBodyPair{Header: c.headers[1], Body: &block.Body{}, HeaderHash: c.hashes[1]})
			t.Logf("the committed n-1 added while the head moves to n: %v", err)
			require.NoError(t, err, "the committed header is no fork of itself")
		})
	}
}

// A pair without a hash at or below the head carries no proof of a fork: it goes on as before and
// the blocks queue refuses it for its missing hash.
func TestCommitBlockV3PairWithoutAHashBelowTheHeadGoesOnAsBefore(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitWithLaggingExecution(t, c, shardID)
			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))

			fork := newForkPair(t, shardID, 385, 3, c.hashes[1], c.headers[2].GetRound()+1, c.results[1])
			fork.HeaderHash = nil
			err := c.execManager.AddPairForExecution(fork)
			t.Logf("a pair without a hash at the head nonce: %v", err)
			require.ErrorIs(t, err, common.ErrNilHeaderHash)
			requireHeaderNStillToBeExecuted(t, c, c.headersCache, shardID)
		})
	}
}
