package nodesCoordinator

import (
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/common"
)

// ErrDRWAEpochReadiness marks a native DRWA coordinator load failure.
// Startup must not silently fall back to an older or genesis registry.
var ErrDRWAEpochReadiness = errors.New("DRWA epoch validator readiness failed")

// ErrDRWABootstrapEpochMismatch identifies inconsistent native bootstrap epoch coordinates.
var ErrDRWABootstrapEpochMismatch = errors.New("DRWA bootstrap registry epoch does not match selected epoch")

// requireDRWAEpochSets validates the native maps and selectors without
// re-deriving validator keys or changing the native proof-verification API.
// The caller owns the map and must exclude replacement of its entries.
func (ihnc *indexHashedNodesCoordinator) requireDRWAEpochSets(nodes map[uint32]*epochNodesConfig, epoch, shards uint32) error {
	if shards == 0 {
		return ErrInvalidNumberOfShards
	}
	for current := epoch; ; current-- {
		set := nodes[current]
		if set == nil {
			return fmt.Errorf("%w epoch=%d", ErrEpochNodesConfigDoesNotExist, current)
		}
		parameters, err := ihnc.chainParametersHandler.ChainParametersForEpoch(current)
		if err != nil {
			return err
		}
		set.mutNodesMaps.RLock()
		err = requireDRWAShardSets(set, shards, parameters.ShardConsensusGroupSize, parameters.MetachainConsensusGroupSize)
		set.mutNodesMaps.RUnlock()
		if err != nil {
			return fmt.Errorf("DRWA epoch %d: %w", current, err)
		}
		// At genesis there is no representable previous epoch.
		if current == 0 || current != epoch {
			return nil
		}
	}
}

func requireDRWAShardSets(set *epochNodesConfig, shards, shardMinimum, metaMinimum uint32) error {
	if metaMinimum == 0 || len(set.eligibleMap[core.MetachainShardId]) < int(metaMinimum) ||
		set.selectors[core.MetachainShardId] == nil {
		return ErrSmallMetachainEligibleListSize
	}
	for shard := uint32(0); shard < shards; shard++ {
		if shardMinimum == 0 || len(set.eligibleMap[shard]) < int(shardMinimum) || set.selectors[shard] == nil {
			return fmt.Errorf("%w shard=%d", ErrSmallShardEligibleListSize, shard)
		}
	}
	return nil
}

// InstallDRWABootstrapSets restores the exact native bootstrap registry using
// the same decoder and selector construction as LoadState, then checks both
// required epochs for every shard before publishing the map. Genesis uses the
// already installed native genesis set. Ordinary callers do not invoke this.
func (ihnc *indexHashedNodesCoordinator) InstallDRWABootstrapSets(registry NodesCoordinatorRegistryHandler, epoch, shards, destinationShard uint32) error {
	ihnc.mutNodesConfig.Lock()
	defer ihnc.mutNodesConfig.Unlock()
	if shards == 0 {
		return ErrInvalidNumberOfShards
	}
	if destinationShard != core.MetachainShardId && destinationShard >= shards {
		return ErrInvalidShardId
	}
	sets := ihnc.nodesConfig
	if registry != nil {
		// The native shard bootstrap writes CurrentEpoch from the destination
		// shard header; the native factory selects the metachain epoch.
		// The meta bootstrap preserves the selected epoch.
		stored := registry.GetCurrentEpoch()
		if stored != epoch && (destinationShard == core.MetachainShardId || epoch == 0 || stored != epoch-1) {
			return ErrDRWABootstrapEpochMismatch
		}
		var err error
		sets, err = ihnc.registryToNodesCoordinator(registry)
		if err != nil {
			return err
		}
	} else if epoch != 0 {
		return ErrEpochNodesConfigDoesNotExist
	}
	if err := ihnc.requireDRWAEpochSets(sets, epoch, shards); err != nil {
		return err
	}
	ihnc.nodesConfig = sets
	ihnc.currentEpoch = epoch
	ihnc.drwaShardCount.Store(shards)
	return nil
}

// stopDRWAEpoch requests the existing native stop boundary for a DRWA-only
// epoch readiness failure. It never converts the fault into a token outcome.
func (ihnc *indexHashedNodesCoordinator) stopDRWAEpoch(err error) {
	log.Error("DRWA nodes coordinator epoch readiness failed", "error", err.Error())
	select {
	case ihnc.chanStopNode <- endProcess.ArgEndProcess{Reason: common.DRWAExecutionFailure, Description: "DRWA epoch sets unavailable"}:
	default:
	}
}
