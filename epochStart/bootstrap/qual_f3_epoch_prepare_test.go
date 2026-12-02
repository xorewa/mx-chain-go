package bootstrap

import (
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

type qualF3PrepareCoordinator struct {
	*shardingMocks.NodesCoordinatorStub
	prepare func(data.HeaderHandler, data.BodyHandler) error
}

func (c *qualF3PrepareCoordinator) PrepareDRWAEpoch(h data.HeaderHandler, b data.BodyHandler) error {
	return c.prepare(h, b)
}

// Both network and storage-import bootstrap consume NodesConfigFromMetaBlock.
// Exercise its strict preparation error propagation, not a complete node start.
func TestQualF3StrictBootstrapPreparationPropagates(t *testing.T) {
	for _, failureEpoch := range []uint32{0, 1, 2} {
		args := getSyncValidatorStatusArgs()
		args.DRWAConfigured = true
		args.EnableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{}
		s, err := NewSyncValidatorStatus(args)
		require.NoError(t, err)
		s.miniBlocksSyncer = &epochStartMocks.PendingMiniBlockSyncHandlerStub{
			SyncPendingMiniBlocksCalled: func([]data.MiniBlockHeaderHandler, context.Context) error { return nil },
			GetMiniBlocksCalled:         func() (map[string]*block.MiniBlock, error) { return map[string]*block.MiniBlock{}, nil },
		}
		fault := errors.Join(nodesCoordinator.ErrEpochNodesConfigDoesNotExist, errors.New("controlled preparation failure"))
		var seen []uint32
		s.nodeCoordinator = &qualF3PrepareCoordinator{NodesCoordinatorStub: &shardingMocks.NodesCoordinatorStub{}, prepare: func(h data.HeaderHandler, _ data.BodyHandler) error {
			seen = append(seen, h.GetEpoch())
			if h.GetEpoch() == failureEpoch {
				return fault
			}
			return nil
		}}
		if failureEpoch == 0 {
			s.nodeCoordinator = &shardingMocks.NodesCoordinatorStub{}
		}
		prev := &block.MetaBlock{Epoch: 1, Nonce: 2, EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}}}}
		curr := &block.MetaBlock{Epoch: 2, Nonce: 3, EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}}}}
		registry, _, _, err := s.NodesConfigFromMetaBlock(curr, prev)
		require.Nil(t, registry)
		if failureEpoch == 0 {
			require.ErrorContains(t, err, "DRWA nodes coordinator preparation unavailable")
			require.Empty(t, seen)
		} else {
			require.ErrorIs(t, err, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
			require.Equal(t, failureEpoch, seen[len(seen)-1])
		}
	}
}
