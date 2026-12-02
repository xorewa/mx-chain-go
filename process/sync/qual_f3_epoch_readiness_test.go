package sync_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/sync"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/stretchr/testify/require"
)

func TestQualF3SyncRefusesDRWAEpochReadinessFailure(t *testing.T) {
	fault := errors.Join(nodesCoordinator.ErrDRWAEpochReadiness, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
	meta := CreateMetaBootstrapMockArguments()
	meta.StorageBootstrapper = &mock.StorageBootstrapperMock{LoadFromStorageCalled: func() error { return fault }}
	mb, err := sync.NewMetaBootstrap(meta)
	require.NoError(t, err)
	require.ErrorIs(t, mb.StartSyncingBlocks(), nodesCoordinator.ErrDRWAEpochReadiness)
	shard := CreateShardBootstrapMockArguments()
	shard.StorageBootstrapper = &mock.StorageBootstrapperMock{LoadFromStorageCalled: func() error { return fault }}
	sb, err := sync.NewShardBootstrap(shard)
	require.NoError(t, err)
	require.ErrorIs(t, sb.StartSyncingBlocks(), nodesCoordinator.ErrDRWAEpochReadiness)
}
