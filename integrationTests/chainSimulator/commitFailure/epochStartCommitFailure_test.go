package commitFailure

import (
	"fmt"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	testsChainSimulator "github.com/multiversx/mx-chain-go/integrationTests/chainSimulator"
	"github.com/multiversx/mx-chain-go/node/chainSimulator"
	"github.com/multiversx/mx-chain-go/node/chainSimulator/components/api"
	"github.com/multiversx/mx-chain-go/node/chainSimulator/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
)

const (
	defaultPathToInitialConfig = "../../../cmd/node/config/"
	roundsPerEpoch             = 10
	// the Supernova epoch of the node configuration is 2: the epoch-3 start block is a V3 block
	// carrying the execution result of the last epoch-2 block, like block 385 of the live stall
	failedEpochStart = uint32(3)
)

// epochStartSaveFailureStorer keeps the node's execution results unit and fails, once, the
// execution result save of the commit of the start block of the given epoch, with the error of a
// real pruning storer that has no persister for the requested epoch
type epochStartSaveFailureStorer struct {
	storage.Storer
	chain              data.ChainHandler
	missingEpochStorer storage.Storer
	epoch              uint32

	mut          sync.Mutex
	failed       bool
	failure      error
	failedKey    []byte
	failedHeader data.HeaderHandler
}

func (s *epochStartSaveFailureStorer) PutInEpoch(key, data []byte, epoch uint32) error {
	s.mut.Lock()
	defer s.mut.Unlock()

	// the commit sets the header as current block before it saves the execution results
	committing := s.chain.GetCurrentBlockHeader()
	shouldFail := !s.failed && !check.IfNil(committing) &&
		committing.IsStartOfEpochBlock() && committing.GetEpoch() == s.epoch
	if !shouldFail {
		return s.Storer.PutInEpoch(key, data, epoch)
	}

	s.failed = true
	s.failure = s.missingEpochStorer.PutInEpoch(key, data, epoch)
	s.failedKey = append([]byte(nil), key...)
	s.failedHeader = committing

	return s.failure
}

func (s *epochStartSaveFailureStorer) getFailure() (error, []byte, data.HeaderHandler) {
	s.mut.Lock()
	defer s.mut.Unlock()

	return s.failure, s.failedKey, s.failedHeader
}

func createStorerWithOnlyEpoch(t *testing.T, epoch uint32) storage.Storer {
	epochsData := pruning.EpochArgs{
		StartingEpoch:         epoch,
		NumOfEpochsToKeep:     1,
		NumOfActivePersisters: 1,
	}
	storer, err := pruning.NewPruningStorer(pruning.StorerArgs{
		PruningEnabled:   true,
		Identifier:       dataRetriever.ExecutionResultsUnit.String(),
		ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 1),
		PathManager:      &testscommon.PathManagerStub{},
		CacheConf:        storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 100, Shards: 1},
		PersisterFactory: &storageMock.PersisterFactoryStub{
			CreateCalled: func(_ string) (storage.Persister, error) {
				return database.NewMemDB(), nil
			},
		},
		Notifier:               &storageMock.EpochStartNotifierStub{},
		EpochsData:             epochsData,
		PersistersTracker:      pruning.NewPersistersTracker(epochsData),
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{},
		CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{},
		MaxBatchSize:           1,
		StateStatsHandler:      disabled.NewStateStatistics(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = storer.Close()
	})

	return storer
}

func installEpochStartSaveFailure(t *testing.T, node process.NodeHandler, epoch uint32) *epochStartSaveFailureStorer {
	store := node.GetDataComponents().StorageService()
	original, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)

	wrapped := &epochStartSaveFailureStorer{
		Storer:             original,
		chain:              node.GetDataComponents().Blockchain(),
		missingEpochStorer: createStorerWithOnlyEpoch(t, epoch+100),
		epoch:              epoch,
	}
	store.AddStorer(dataRetriever.ExecutionResultsUnit, wrapped)

	return wrapped
}

func startSimulator(t *testing.T) testsChainSimulator.ChainSimulator {
	roundsPerEpochOption := core.OptionalUint64{HasValue: true, Value: roundsPerEpoch}
	cs, err := chainSimulator.NewChainSimulator(chainSimulator.ArgsChainSimulator{
		BypassTxSignatureCheck:         true,
		BypassCreateBlockTimeCheck:     true,
		TempDir:                        t.TempDir(),
		PathToInitialConfig:            defaultPathToInitialConfig,
		NumOfShards:                    1,
		RoundDurationInMillis:          uint64(4000),
		SupernovaRoundDurationInMillis: uint64(400),
		RoundsPerEpoch:                 roundsPerEpochOption,
		SupernovaRoundsPerEpoch:        roundsPerEpochOption,
		ApiInterface:                   api.NewNoApiInterface(),
		MinNodesPerShard:               1,
		MetaChainMinNodes:              1,
	})
	require.NoError(t, err)
	require.NotNil(t, cs)
	t.Cleanup(cs.Close)

	return cs
}

// The commit of an epoch-start block fails to persist the execution result of the last block of the
// previous epoch. Once the storage error is gone, the node must commit the start of that epoch again
// and keep changing epochs, with its epoch start trigger and its storers in the new epoch.
func TestChainSimulator_EpochStartBlockSaveFailureIsRetried(t *testing.T) {
	if testing.Short() {
		t.Skip("this is not a short test")
	}

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(fmt.Sprintf("shard %d", shardID), func(t *testing.T) {
			cs := startSimulator(t)
			require.NoError(t, cs.GenerateBlocksUntilEpochIsReached(int32(failedEpochStart-1)))

			node := cs.GetNodeHandler(shardID)
			faultyStorer := installEpochStartSaveFailure(t, node, failedEpochStart)
			chain := node.GetDataComponents().Blockchain()

			var errGenerate error
			for i := 0; i < 4*roundsPerEpoch && errGenerate == nil; i++ {
				errGenerate = cs.GenerateBlocks(1)
			}
			failure, failedKey, failedHeader := faultyStorer.getFailure()
			require.Error(t, errGenerate, "the commit of the epoch-start block must fail")
			require.Error(t, failure)
			require.Contains(t, failure.Error(), "not found")
			require.Contains(t, errGenerate.Error(), failure.Error())
			require.True(t, failedHeader.IsStartOfEpochBlock())
			t.Logf("failed commit of epoch-start block nonce %d epoch %d: %v", failedHeader.GetNonce(), failedHeader.GetEpoch(), errGenerate)
			require.Equal(t, failedHeader.GetNonce()-1, chain.GetCurrentBlockHeader().GetNonce(), "the failed commit leaves the head on the previous block")
			require.Equal(t, failedEpochStart-1, chain.GetCurrentBlockHeader().GetEpoch())

			// the storage error is gone: the node must commit the start of the epoch and go on
			err := cs.GenerateBlocksUntilEpochIsReached(int32(failedEpochStart + 1))
			require.NoError(t, err, "the node must recover from the failed epoch-start commit")

			trigger := node.GetProcessComponents().EpochStartTrigger()
			require.Equal(t, failedEpochStart+1, chain.GetCurrentBlockHeader().GetEpoch())
			require.Equal(t, failedEpochStart+1, trigger.Epoch())
			require.False(t, trigger.IsEpochStart())
			require.Equal(t, failedEpochStart+1, node.GetCoreComponents().EnableEpochsHandler().GetCurrentEpoch())

			epochStartHeader, err := trigger.GetEpochStartHdrFromStorage(failedEpochStart)
			require.NoError(t, err, "the start block of the failed epoch is stored")
			require.True(t, epochStartHeader.IsStartOfEpochBlock())
			require.Equal(t, failedHeader.GetNonce(), epochStartHeader.GetNonce())
			require.Equal(t, failedEpochStart, epochStartHeader.GetEpoch())

			// the start block committed on retry is the one the next blocks build on, in the block storer
			headersUnit := dataRetriever.BlockHeaderUnit
			if shardID == core.MetachainShardId {
				headersUnit = dataRetriever.MetaBlockUnit
			}
			headersStorer, err := node.GetDataComponents().StorageService().GetStorer(headersUnit)
			require.NoError(t, err)
			epochStartHash, err := core.CalculateHash(node.GetCoreComponents().InternalMarshalizer(), node.GetCoreComponents().Hasher(), epochStartHeader)
			require.NoError(t, err)
			_, err = headersStorer.SearchFirst(epochStartHash)
			require.NoError(t, err, "the epoch-start block is stored")

			// the execution result that failed to save is in the execution results unit of its epoch
			executionResults, err := node.GetDataComponents().StorageService().GetStorer(dataRetriever.ExecutionResultsUnit)
			require.NoError(t, err)
			_, err = executionResults.GetFromEpoch(failedKey, failedEpochStart-1)
			require.NoError(t, err, "the execution result that failed to save is stored after the retry")
		})
	}
}
