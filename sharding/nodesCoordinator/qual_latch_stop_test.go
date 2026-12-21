package nodesCoordinator

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// LATCH finding 2. The node's stop channel has one slot (node/nodeRunner.go
// chanStopNodeProcess := make(chan endProcess.ArgEndProcess, 1)) and one
// reader (waitForSignal), which ends the node run for every reason. The
// readiness stop is non-blocking so that it cannot deadlock the epoch
// notifier. When the slot is empty the DRWA stop is queued; when it is full,
// a stop or restart is already queued and ends the run, and the failed epoch
// is not published (currentEpoch unchanged), so a restart re-runs the
// startup readiness check before any processing component
// (installDRWAStartupSets) and a repeated epoch action fails again.
func TestQualLatchReadinessStopIsNeverLostSilently(t *testing.T) {
	args := createArguments()
	args.ChanStopNode = make(chan endProcess.ArgEndProcess, 1)
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, nc.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))

	// Empty slot: the readiness failure is queued as the DRWA stop.
	nc.EpochStartAction(&block.MetaBlockV3{Epoch: 1})
	require.Equal(t, common.DRWAExecutionFailure, (<-args.ChanStopNode).Reason)
	require.EqualValues(t, 0, nc.currentEpoch)

	// Full slot (a shuffle-out restart already queued): the action neither
	// blocks nor publishes the epoch; the queued signal still ends the run.
	args.ChanStopNode <- endProcess.ArgEndProcess{Reason: common.ShuffledOut}
	done := make(chan struct{})
	go func() {
		nc.EpochStartAction(&block.MetaBlockV3{Epoch: 1})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the readiness stop must not block the epoch notifier")
	}
	require.EqualValues(t, 0, nc.currentEpoch, "the unready epoch is never published")
	require.Len(t, args.ChanStopNode, 1)
	require.Equal(t, common.ShuffledOut, (<-args.ChanStopNode).Reason)
	// The condition is not forgotten: the next epoch action fails and stops again.
	nc.EpochStartAction(&block.MetaBlockV3{Epoch: 1})
	require.Equal(t, common.DRWAExecutionFailure, (<-args.ChanStopNode).Reason)
	require.EqualValues(t, 0, nc.currentEpoch)
}

// LATCH finding 3. The epoch action checks both epochs an R1 lookup of a
// block of the new epoch can use: the new one and the previous one. A
// retained older epoch is outside that domain.
func TestQualLatchEpochActionChecksBothLookupEpochs(t *testing.T) {
	newCoordinator := func() (*indexHashedNodesCoordinator, chan endProcess.ArgEndProcess) {
		args := createArguments()
		args.ChanStopNode = make(chan endProcess.ArgEndProcess, 1)
		nc, err := NewIndexHashedNodesCoordinator(args)
		require.NoError(t, err)
		require.NoError(t, nc.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
		return nc, args.ChanStopNode
	}
	nc, stops := newCoordinator()
	nc.mutNodesConfig.Lock()
	nc.nodesConfig[1] = nc.nodesConfig[0]
	nc.mutNodesConfig.Unlock()
	nc.EpochStartAction(&block.MetaBlockV3{Epoch: 1})
	require.Empty(t, stops, "both epochs ready")
	require.EqualValues(t, 1, nc.currentEpoch)

	for _, broken := range []uint32{0, 1} {
		nc, stops = newCoordinator()
		nc.mutNodesConfig.Lock()
		good := nc.nodesConfig[0]
		bad := &epochNodesConfig{eligibleMap: map[uint32][]Validator{}, selectors: good.selectors}
		if broken == 0 {
			nc.nodesConfig[0], nc.nodesConfig[1] = bad, good
		} else {
			nc.nodesConfig[1] = bad
		}
		nc.mutNodesConfig.Unlock()
		nc.EpochStartAction(&block.MetaBlockV3{Epoch: 1})
		require.Len(t, stops, 1, "broken epoch %d is checked", broken)
		require.Equal(t, common.DRWAExecutionFailure, (<-stops).Reason, "broken epoch %d", broken)
		require.EqualValues(t, 0, nc.currentEpoch)
	}
}
