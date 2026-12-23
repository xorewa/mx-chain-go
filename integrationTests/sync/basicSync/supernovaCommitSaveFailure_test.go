package basicSync

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// failingExecutionResultsStorer keeps the node's own execution results unit and, while armed,
// routes PutInEpoch to a real pruning storer that has no persister for the requested epoch, so
// the commit gets the same error a node gets when the epoch persister is missing from the map
type failingExecutionResultsStorer struct {
	storage.Storer
	missingEpochStorer storage.Storer

	mut        sync.Mutex
	armed      bool
	failures   []error
	failedKeys [][]byte
}

func (s *failingExecutionResultsStorer) PutInEpoch(key, data []byte, epoch uint32) error {
	s.mut.Lock()
	armed := s.armed
	s.mut.Unlock()
	if !armed {
		return s.Storer.PutInEpoch(key, data, epoch)
	}

	err := s.missingEpochStorer.PutInEpoch(key, data, epoch)
	s.mut.Lock()
	s.failures = append(s.failures, err)
	s.failedKeys = append(s.failedKeys, append([]byte(nil), key...))
	s.mut.Unlock()

	return err
}

func (s *failingExecutionResultsStorer) setArmed(armed bool) {
	s.mut.Lock()
	s.armed = armed
	s.mut.Unlock()
}

func (s *failingExecutionResultsStorer) getFailures() ([]error, [][]byte) {
	s.mut.Lock()
	defer s.mut.Unlock()

	return append([]error(nil), s.failures...), append([][]byte(nil), s.failedKeys...)
}

func createPruningStorerWithOnlyEpoch(t *testing.T, epoch uint32) storage.Storer {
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

	return storer
}

func installFailingExecutionResultsStorer(t *testing.T, node *integrationTests.TestProcessorNode) *failingExecutionResultsStorer {
	original, err := node.Storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)

	// the chain runs in epoch 0; this storer only holds epoch 1, exactly like the live node
	// whose map no longer held the epoch of the execution result being committed
	missingEpochStorer := createPruningStorerWithOnlyEpoch(t, 1)
	t.Cleanup(func() {
		_ = missingEpochStorer.Close()
	})

	wrapped := &failingExecutionResultsStorer{
		Storer:             original,
		missingEpochStorer: missingEpochStorer,
	}
	node.Storage.AddStorer(dataRetriever.ExecutionResultsUnit, wrapped)

	return wrapped
}

func currentNonce(node *integrationTests.TestProcessorNode) uint64 {
	header := node.BlockChain.GetCurrentBlockHeader()
	if check.IfNil(header) {
		return 0
	}

	return header.GetNonce()
}

func logExecutionState(t *testing.T, label string, node *integrationTests.TestProcessorNode) {
	lastNotarizedNonce := "n/a"
	lastNotarized, err := node.ExecutionManager.GetLastNotarizedExecutionResult()
	if err == nil && !check.IfNil(lastNotarized) {
		lastNotarizedNonce = fmt.Sprintf("%d", lastNotarized.GetHeaderNonce())
	}
	pendingNonces := make([]uint64, 0)
	pending, errPending := node.ExecutionManager.GetPendingExecutionResults()
	for _, result := range pending {
		pendingNonces = append(pendingNonces, result.GetHeaderNonce())
	}
	t.Logf("%s: shard %d current nonce %d, tracker last notarized %s, pending %v (err %v), final nonce %d",
		label,
		node.ShardCoordinator.SelfId(),
		currentNonce(node),
		lastNotarizedNonce,
		pendingNonces,
		errPending,
		node.ForkDetector.GetHighestFinalBlockNonce(),
	)
}

// A syncing node fails to persist the execution result carried by a final block (the PutInEpoch
// error of a pruning storer without the epoch persister). Once the storage error is gone, the node
// must commit that block on retry and follow the chain again.
func TestSupernovaSync_FinalBlockSaveFailureIsRetried(t *testing.T) {
	if testing.Short() {
		t.Skip("this is not a short test")
	}

	// shard node only: the metachain nodes of this harness cannot execute V3 blocks (their genesis
	// validator statistics root is a placeholder), so their headers carry no execution results;
	// the metachain revert is covered in process/block
	maxShards := uint32(1)
	shardId := uint32(0)
	numNodesPerShard := 3
	numMetaNodes := 1

	enableEpochs := integrationTests.CreateEnableEpochsConfig()
	enableEpochs.AndromedaEnableEpoch = uint32(0)
	enableEpochs.SupernovaEnableEpoch = uint32(0)
	roundsConfig := integrationTests.GetSupernovaRoundConfigActivatedAt(2)

	nodes := make([]*integrationTests.TestProcessorNode, 0, numNodesPerShard+numMetaNodes)
	connectableNodes := make([]integrationTests.Connectable, 0)
	for i := 0; i < numNodesPerShard; i++ {
		node := integrationTests.NewTestProcessorNode(integrationTests.ArgTestProcessorNode{
			MaxShards:            maxShards,
			NodeShardId:          shardId,
			TxSignPrivKeyShardId: shardId,
			WithSync:             true,
			EpochsConfig:         &enableEpochs,
			RoundsConfig:         &roundsConfig,
		})
		nodes = append(nodes, node)
		connectableNodes = append(connectableNodes, node)
	}
	for i := 0; i < numMetaNodes; i++ {
		node := integrationTests.NewTestProcessorNode(integrationTests.ArgTestProcessorNode{
			MaxShards:            maxShards,
			NodeShardId:          core.MetachainShardId,
			TxSignPrivKeyShardId: shardId,
			WithSync:             true,
			EpochsConfig:         &enableEpochs,
			RoundsConfig:         &roundsConfig,
		})
		nodes = append(nodes, node)
		connectableNodes = append(connectableNodes, node)
	}

	shardLeader := nodes[0]
	metaLeader := nodes[numNodesPerShard]
	leaders := []*integrationTests.TestProcessorNode{shardLeader, metaLeader}

	// a node that only syncs: never a leader
	faultyNode := nodes[numNodesPerShard-1]
	referenceNode := shardLeader

	integrationTests.ConnectNodes(connectableNodes)

	defer func() {
		for _, n := range nodes {
			n.Close()
		}
	}()

	for _, n := range nodes {
		_ = n.StartSync()
		// headers carry execution results only when the asynchronous execution runs
		n.ExecutionManager.StartExecution()
	}

	faultyStorer := installFailingExecutionResultsStorer(t, faultyNode)

	time.Sleep(integrationTests.P2pBootstrapDelay)

	round := uint64(0)
	nonce := uint64(0)
	round = integrationTests.IncrementAndPrintRound(round)
	integrationTests.UpdateRound(nodes, round)
	nonce++

	proposeRounds := func(numRounds int) {
		for i := 0; i < numRounds; i++ {
			integrationTests.ProposeBlockWithProof(nodes, leaders, round, nonce)

			time.Sleep(integrationTests.SyncDelay)

			round = integrationTests.IncrementAndPrintRound(round)
			integrationTests.UpdateRound(nodes, round)
			nonce++
		}
		time.Sleep(integrationTests.SyncDelay)
	}

	proposeRounds(5)
	logExecutionState(t, "before the storage failure", faultyNode)
	require.Equal(t, currentNonce(referenceNode), currentNonce(faultyNode), "the syncing node must be in sync before the storage failure")
	nonceBeforeFailure := currentNonce(faultyNode)

	faultyStorer.setArmed(true)
	proposeRounds(3)
	faultyStorer.setArmed(false)
	logExecutionState(t, "after the storage failure window", faultyNode)

	failures, failedKeys := faultyStorer.getFailures()
	require.NotEmpty(t, failures, "the execution result save must have been attempted and failed")
	require.EqualError(t, failures[0], "put in epoch: persister for epoch 0 not found")
	t.Logf("failed PutInEpoch calls: %d, first error: %v", len(failures), failures[0])
	require.Equal(t, nonceBeforeFailure, currentNonce(faultyNode), "the failed commit must leave the head on the previous block")
	require.Greater(t, referenceNode.ForkDetector.GetHighestFinalBlockNonce(), nonceBeforeFailure,
		"the block the syncing node failed to save is final on the network")

	proposeRounds(6)
	logExecutionState(t, "after the storage recovered", faultyNode)
	logExecutionState(t, "reference node", referenceNode)

	require.Greater(t, currentNonce(faultyNode), nonceBeforeFailure, "the syncing node must commit the block it failed to save")
	require.Equal(t, currentNonce(referenceNode), currentNonce(faultyNode), "the syncing node must follow the chain again")
	require.Equal(t, referenceNode.BlockChain.GetCurrentBlockHeaderHash(), faultyNode.BlockChain.GetCurrentBlockHeaderHash())

	// the execution results the failed commits could not save are persisted by the retried commit
	for _, key := range failedKeys {
		require.NoError(t, faultyStorer.Storer.Has(key), "execution result %x must be persisted after the retry", key)
	}
}
