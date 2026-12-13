package nodesCoordinator

import (
	"errors"
	"fmt"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/common"
)

// ErrDRWAEpochReadiness marks a native DRWA coordinator load failure.
// Startup must not silently fall back to an older or genesis registry.
var ErrDRWAEpochReadiness = errors.New("DRWA epoch validator readiness failed")

// ErrDRWABootstrapEpochMismatch identifies inconsistent native bootstrap epoch coordinates.
var ErrDRWABootstrapEpochMismatch = errors.New("DRWA bootstrap registry epoch does not match selected epoch")

// RetainDRWABootstrapEpochs extends the view of the native coordinator used
// to reconstruct authenticated bootstrap history.
func (ihnc *indexHashedNodesCoordinator) RetainDRWABootstrapEpochs(width uint32) {
	ihnc.mutNodesConfig.Lock()
	ihnc.drwaHistoryWidth = max(ihnc.drwaHistoryWidth, width)
	ihnc.mutNodesConfig.Unlock()
}

// RetainDRWARuntimeReplayHistory retains every epoch that can still be used
// by a pending native replay block and its predecessor. Within the local
// committed chain the epoch can increase at most once per block.
func (ihnc *indexHashedNodesCoordinator) RetainDRWARuntimeReplayHistory(maxNonceGap uint64) {
	width := uint32(min(maxNonceGap, math.MaxUint32-1)) + 1
	ihnc.RetainDRWABootstrapEpochs(width)
}

// RetainDRWACheckpointValidatorSets protects the authenticated sets already
// available to this coordinator. Native selection does not provide a proof
// that an older checkpoint can no longer be selected by a restarting peer.
func (ihnc *indexHashedNodesCoordinator) RetainDRWACheckpointValidatorSets() {
	ihnc.RetainDRWABootstrapEpochs(math.MaxUint32)
}

func (ihnc *indexHashedNodesCoordinator) historyWidth() uint32 {
	return max(uint32(nodesCoordinatorStoredEpochs), ihnc.drwaHistoryWidth)
}

func previousValidatorEpoch(epoch uint32) uint32 {
	if epoch == 0 {
		return 0
	}
	return epoch - 1
}

// requireDRWAEpochSets validates the native maps and selectors without
// re-deriving validator keys or changing the native proof-verification API.
// The caller owns the map and must exclude replacement of its entries.
func (ihnc *indexHashedNodesCoordinator) requireDRWAEpochSets(nodes map[uint32]*epochNodesConfig, epoch, shards uint32) error {
	return ihnc.requireDRWAEpochRange(nodes, previousValidatorEpoch(epoch), epoch, shards)
}

func (ihnc *indexHashedNodesCoordinator) requireDRWAEpochRange(nodes map[uint32]*epochNodesConfig, oldest, epoch, shards uint32) error {
	if shards == 0 {
		return ErrInvalidNumberOfShards
	}
	if oldest > epoch {
		return ErrDRWABootstrapEpochMismatch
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
		if current == oldest {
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
	if registry != nil {
		stored := registry.GetCurrentEpoch()
		if stored != epoch && (destinationShard == core.MetachainShardId || epoch == 0 || stored != epoch-1) {
			return ErrDRWABootstrapEpochMismatch
		}
	}
	return ihnc.InstallDRWABootstrapReplaySets(registry, epoch, shards, destinationShard, previousValidatorEpoch(epoch))
}

// InstallDRWABootstrapReplaySets restores the complete validator history for
// the first native replayed block through the selected epoch.
func (ihnc *indexHashedNodesCoordinator) InstallDRWABootstrapReplaySets(registry NodesCoordinatorRegistryHandler, epoch, shards, destinationShard, oldest uint32) error {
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
		stored := registry.GetCurrentEpoch()
		if stored > epoch || (destinationShard == core.MetachainShardId && stored != epoch) {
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
	oldest = min(oldest, previousValidatorEpoch(epoch))
	if err := ihnc.requireDRWAEpochRange(sets, oldest, epoch, shards); err != nil {
		return fmt.Errorf("%w: %w", ErrDRWAEpochReadiness, err)
	}
	ihnc.nodesConfig = sets
	ihnc.drwaHistoryWidth = max(ihnc.drwaHistoryWidth, epoch-oldest+1)
	ihnc.currentEpoch = epoch
	ihnc.drwaBootstrapSelectedEpoch = epoch
	ihnc.drwaRetentionEpoch = epoch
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
