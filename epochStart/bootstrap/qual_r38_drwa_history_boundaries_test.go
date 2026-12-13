package bootstrap

import (
	"encoding/json"
	"math"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/stretchr/testify/require"
)

// The history step is an optional extension for a particular anchor; for
// other native coordinates it must leave its registry and status owner alone.
func TestQualR38DRWAHistoryAnchorBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		current, anchor, start uint32
		want                   error
	}{
		{"current anchor with previous absent", 3, 3, 0, nil},
		{"anchor below previous requires an authenticated source", 4, 2, 0, epochStart.ErrNotEpochStartBlock},
		{"anchor at start epoch", 3, 2, 2, nil},
		{"genesis with maximum anchor", 0, math.MaxUint32, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: tc.current,
				EpochsConfig: map[string]*nodesCoordinator.EpochValidators{strconv.FormatUint(uint64(tc.current), 10): {}}}
			handler := &syncValidatorStatus{}
			e := &epochStartBootstrap{epochStartMeta: &block.MetaBlock{Epoch: tc.current},
				nodesConfig: registry, nodesConfigHandler: handler, startEpoch: tc.start}
			before, err := json.Marshal(registry)
			require.NoError(t, err)
			blocks, err := e.completeDRWAShardHistory(tc.anchor, nil)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, blocks)
			require.Same(t, registry, e.nodesConfig)
			require.Same(t, handler, e.nodesConfigHandler)
			after, err := json.Marshal(e.nodesConfig)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestQualR38DRWALocalMissingRegistry(t *testing.T) {
	handler := &syncValidatorStatus{}
	e := &epochStartBootstrap{nodesConfigHandler: handler, drwaPersistedAnchor: 3}
	e.baseData.lastEpoch = 3
	var refusal error
	require.NotPanics(t, func() {
		refusal = e.checkDRWALocalRegistry()
	}, "absent native registry must return a typed startup error, not panic")
	require.ErrorIs(t, refusal, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	require.Nil(t, e.nodesConfig)
	require.Same(t, handler, e.nodesConfigHandler)
	registry := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: 3,
		EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"2": {}, "3": {}}}
	e.nodesConfig = registry
	before, err := json.Marshal(registry)
	require.NoError(t, err)
	require.NoError(t, e.checkDRWALocalRegistry())
	require.Same(t, handler, e.nodesConfigHandler)
	require.Same(t, registry, e.nodesConfig)
	after, err := json.Marshal(registry)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
