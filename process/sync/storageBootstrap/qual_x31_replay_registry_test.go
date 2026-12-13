package storageBootstrap

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

type qualX31StorageCoordinator struct {
	*shardingMocks.NodesCoordinatorMock
	replayLoads int
	oldest      uint32
}

func (c *qualX31StorageCoordinator) DRWAReplayReadinessEnabled() bool { return true }

func (c *qualX31StorageCoordinator) LoadDRWAStateForReplay(_ []byte, oldest uint32) error {
	c.replayLoads++
	c.oldest = oldest
	return nil
}

func TestQualX31StorageRefusesInvalidNativeReplayBeforeRegistryLoad(t *testing.T) {
	coordinator := &qualX31StorageCoordinator{NodesCoordinatorMock: &shardingMocks.NodesCoordinatorMock{}}
	storer := &storageBootstrapper{
		nodesCoordinator: coordinator,
		blkc: &testscommon.ChainHandlerStub{GetCurrentBlockHeaderCalled: func() data.HeaderHandler {
			return &block.HeaderV3{Epoch: 8, Nonce: 10}
		}},
	}
	err := storer.loadNodesCoordinatorState(bootstrapStorage.BootstrapData{NodesCoordinatorConfigKey: []byte("retained")})
	require.ErrorIs(t, err, nodesCoordinator.ErrDRWAEpochReadiness)
	require.ErrorIs(t, err, common.ErrNilLastExecutionResultHandler)
	require.Zero(t, coordinator.replayLoads)
}

type qualX31StoredHeaders struct {
	storageBootstrapperHandler
	t      *testing.T
	header data.HeaderHandler
}

func (h *qualX31StoredHeaders) getHeader(hash []byte) (data.HeaderHandler, error) {
	h.t.Helper()
	require.Equal(h.t, []byte("first"), hash)
	return h.header, nil
}

func TestQualX31StorageLoadsExactNativeReplayFloor(t *testing.T) {
	coordinator := &qualX31StorageCoordinator{NodesCoordinatorMock: &shardingMocks.NodesCoordinatorMock{}}
	first := &block.HeaderV3{Epoch: 6, Nonce: 9, PrevHash: []byte("executed")}
	anchor := &block.HeaderV3{
		Epoch: 7, Nonce: 10, PrevHash: []byte("first"),
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderHash: first.PrevHash, HeaderNonce: 8, HeaderEpoch: 6,
		}},
	}
	storer := &storageBootstrapper{
		nodesCoordinator: coordinator,
		bootstrapper:     &qualX31StoredHeaders{t: t, header: first},
		blkc: &testscommon.ChainHandlerStub{GetCurrentBlockHeaderCalled: func() data.HeaderHandler {
			return anchor
		}},
	}
	require.NoError(t, storer.loadNodesCoordinatorState(bootstrapStorage.BootstrapData{NodesCoordinatorConfigKey: []byte("retained")}))
	require.Equal(t, 1, coordinator.replayLoads)
	require.EqualValues(t, 5, coordinator.oldest)
}
