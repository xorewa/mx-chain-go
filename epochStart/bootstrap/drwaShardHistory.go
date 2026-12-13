package bootstrap

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/process"
)

// Only the existing native import-db requester needs a different miniblock
// source coordinate. It uses copies of the already checked native headers.
type drwaBootstrapPeerSource struct {
	timeout time.Duration
	prepare func(data.HeaderHandler) error
}

// completeDRWAShardHistory handles the legacy and import anchor, which has no
// native V3 execution backfill.
func (e *epochStartBootstrap) completeDRWAShardHistory(anchor uint32, imported []drwaBootstrapPeerSource) ([]*block.MiniBlock, error) {
	if check.IfNil(e.epochStartMeta) || e.nodesConfig == nil {
		return nil, epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}
	current := e.epochStartMeta.GetEpoch()
	if current <= e.startEpoch || anchor >= current || anchor <= e.startEpoch {
		return nil, nil
	}
	return e.completeDRWAHistory(anchor-1, imported)
}

// completeDRWAReplayHistory uses the same canonical backfill plan as native
// sync. A carried execution result identifies the block before that plan.
func (e *epochStartBootstrap) completeDRWAReplayHistory(anchor data.HeaderHandler, imported []drwaBootstrapPeerSource) ([]*block.MiniBlock, error) {
	if !anchor.IsHeaderV3() {
		return e.completeDRWAShardHistory(anchor.GetEpoch(), imported)
	}
	if check.IfNil(e.epochStartMeta) || e.nodesConfig == nil || anchor.GetEpoch() > e.epochStartMeta.GetEpoch() {
		return nil, epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}
	oldest, err := process.FirstReplayValidatorEpoch(anchor, func(walker data.HeaderHandler) (data.HeaderHandler, error) {
		hash := walker.GetPrevHash()
		if err := e.syncOneHeader(e.syncedHeaders, hash, walker.GetShardID()); err != nil {
			return nil, fmt.Errorf("DRWA native replay predecessor shard=%d nonce=%d hash=%x: %w", walker.GetShardID(), walker.GetNonce()-1, hash, err)
		}
		header, found := e.syncedHeaders[string(hash)]
		if !found || check.IfNil(header) {
			return nil, fmt.Errorf("DRWA native replay predecessor shard=%d nonce=%d hash=%x: %w", walker.GetShardID(), walker.GetNonce()-1, hash, epochStart.ErrMissingHeader)
		}
		return header, nil
	})
	if err != nil {
		return nil, err
	}
	return e.completeDRWAHistory(oldest, imported)
}

func (e *epochStartBootstrap) completeDRWAHistory(oldest uint32, imported []drwaBootstrapPeerSource) ([]*block.MiniBlock, error) {
	current := e.epochStartMeta.GetEpoch()
	// The native selected set and preceding set are already supplied.
	oldest = max(oldest, e.startEpoch)
	if current <= e.startEpoch {
		return nil, nil
	}
	oldest = min(oldest, current-1)
	if oldest == current-1 {
		e.drwaOldestEpoch = &oldest
		return nil, nil
	}
	existing := e.nodesConfig.GetEpochsConfig()
	missing := false
	for epoch := current - 2; ; epoch-- {
		if existing[strconv.FormatUint(uint64(epoch), 10)] == nil {
			missing = true
			break
		}
		if epoch == oldest {
			break
		}
	}
	if !missing {
		e.drwaOldestEpoch = &oldest
		return nil, nil
	}

	source := drwaBootstrapPeerSource{timeout: DefaultTimeToWaitForRequestedData}
	if len(imported) != 0 {
		source = imported[0]
	}
	headers := []data.HeaderHandler{e.epochStartMeta, e.prevEpochStartMeta}
	// Genesis is installed by the native coordinator; it has no epoch-start
	// block to request. Every other historical block links to the next one.
	if current-2 >= max(oldest, 1) {
		older, err := e.syncDRWAOlderEpochStart(source.timeout)
		if err != nil {
			return nil, err
		}
		headers = append(headers, older)
		for older.GetEpoch() > max(oldest, 1) {
			older, err = e.syncDRWAPreviousEpochStart(older, source.timeout)
			if err != nil {
				return nil, err
			}
			headers = append(headers, older)
		}
	}

	// Publish only after all native operations succeed. Reconstruct in
	// chronological order using the same validator-status coordinator.
	pubKey, err := e.cryptoComponentsHolder.PublicKey().ToByteArray()
	if err != nil {
		return nil, err
	}
	status, err := e.newNativeValidatorStatus(pubKey, current-oldest+1)
	if err != nil {
		return nil, err
	}
	linkedHeaders := append([]data.HeaderHandler(nil), headers...)
	slices.Reverse(headers)
	var historicalBlocks []*block.MiniBlock
	for index, header := range headers {
		if source.prepare != nil {
			header = header.ShallowClone()
			if err = source.prepare(header); err != nil {
				return nil, err
			}
			headers[index] = header
		}
		if index < len(headers)-2 {
			blocks, prepareErr := status.processValidatorChangesFor(header)
			if prepareErr != nil {
				return nil, fmt.Errorf("DRWA validator set from metachain epoch start epoch=%d nonce=%d: %w", header.GetEpoch(), header.GetNonce(), prepareErr)
			}
			historicalBlocks = append(historicalBlocks, blocks...)
		}
	}
	registry, destination, recentBlocks, err := status.NodesConfigFromMetaBlock(headers[len(headers)-1], headers[len(headers)-2])
	if err != nil {
		return nil, err
	}
	destination = e.applyShardIDAsObserverIfNeeded(destination)
	if destination == core.AllShardId {
		destination = e.destinationShardAsObserver
		if destination > e.baseData.numberOfShards && destination != core.MetachainShardId {
			destination = e.genesisShardCoordinator.SelfId()
		}
	}
	if destination != e.shardCoordinator.SelfId() {
		return nil, epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}

	// Every overlapping set in the required range must agree with the
	// native registry already selected for this bootstrap.
	newEpochs := registry.GetEpochsConfig()
	for epoch := current; ; epoch-- {
		key := strconv.FormatUint(uint64(epoch), 10)
		set := newEpochs[key]
		if set == nil || (existing[key] != nil && !reflect.DeepEqual(existing[key], set)) {
			return nil, fmt.Errorf("%w: epoch %d", epochStart.ErrMissingNodesConfigForBootstrapEpoch, epoch)
		}
		if epoch == oldest {
			break
		}
	}

	e.drwaOldestEpoch = &oldest
	e.nodesConfig = registry
	e.nodesConfigHandler = status
	e.drwaHistoryHeaders = linkedHeaders
	return append(historicalBlocks, recentBlocks...), nil
}

// syncDRWAOlderEpochStart uses the native bootstrap's already-selected meta
// chain and existing header/proof synchronizer, exactly as for E-1.
func (e *epochStartBootstrap) syncDRWAOlderEpochStart(timeout time.Duration) (data.MetaHeaderHandler, error) {
	if check.IfNil(e.prevEpochStartMeta) || !e.prevEpochStartMeta.IsStartOfEpochBlock() ||
		e.prevEpochStartMeta.GetEpoch() != e.epochStartMeta.GetEpoch()-1 {
		return nil, epochStart.ErrNotEpochStartBlock
	}
	marshalizer, hasher := e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher()
	previousHash, err := core.CalculateHash(marshalizer, hasher, e.prevEpochStartMeta)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(previousHash, e.epochStartMeta.GetEpochStartHandler().GetEconomicsHandler().GetPrevEpochStartHash()) {
		return nil, process.ErrBlockHashDoesNotMatch
	}
	return e.syncDRWAPreviousEpochStart(e.prevEpochStartMeta, timeout)
}

func (e *epochStartBootstrap) syncDRWAPreviousEpochStart(next data.MetaHeaderHandler, timeout time.Duration) (data.MetaHeaderHandler, error) {
	olderHash := next.GetEpochStartHandler().GetEconomicsHandler().GetPrevEpochStartHash()
	previousEpoch := next.GetEpoch() - 1
	dependency := func(cause error) error {
		return fmt.Errorf("DRWA metachain epoch start epoch=%d hash=%x: %w", previousEpoch, olderHash, cause)
	}
	if len(olderHash) == 0 {
		return nil, dependency(process.ErrNilPreviousBlockHash)
	}
	if check.IfNil(e.headersSyncer) {
		return nil, epochStart.ErrNilHeadersSyncer
	}
	e.headersSyncer.ClearFields()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := e.headersSyncer.SyncMissingHeadersByHash([]uint32{core.MetachainShardId}, [][]byte{olderHash}, ctx); err != nil {
		if status, ok := e.headersSyncer.(interface {
			HeaderDependency(uint32, []byte) string
		}); ok {
			if missing := status.HeaderDependency(core.MetachainShardId, olderHash); missing != "" {
				err = fmt.Errorf("missing %s: %w", missing, err)
			}
		}
		return nil, dependency(err)
	}
	headers, err := e.headersSyncer.GetHeaders()
	if err != nil {
		return nil, dependency(err)
	}
	older, ok := headers[string(olderHash)].(data.MetaHeaderHandler)
	if !ok || check.IfNil(older) {
		return nil, dependency(epochStart.ErrMissingHeader)
	}
	if !older.IsStartOfEpochBlock() || older.GetEpoch() != next.GetEpoch()-1 {
		return nil, dependency(epochStart.ErrNotEpochStartBlock)
	}
	calculated, err := core.CalculateHash(e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher(), older)
	if err != nil {
		return nil, dependency(err)
	}
	if !bytes.Equal(calculated, olderHash) {
		return nil, dependency(process.ErrBlockHashDoesNotMatch)
	}
	return older, nil
}

// Local reuse is permitted only when the stored native registry has both
// the executing anchor and its predecessor. No new storage interpretation
// or fabricated registry member is introduced here.
func (e *epochStartBootstrap) checkDRWALocalRegistry() error {
	return e.checkDRWALocalRegistryForAnchor(e.drwaPersistedAnchor)
}

// A shuffled node still uses the native persisted registry to choose its
// destination. Validate the old storage coordinates before changing shards.
// The destination's actual execution anchor is selected later: E and E-1
// must already be available, and completeDRWAShardHistory obtains E-2 if
// that anchor needs it and the native registry does not contain it.
func (e *epochStartBootstrap) checkDRWALocalRegistryForAnchor(requiredAnchor uint32) error {
	if e.nodesConfig == nil {
		return epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}
	anchor := e.drwaPersistedAnchor
	selected := e.baseData.lastEpoch
	stored := e.nodesConfig.GetCurrentEpoch()
	// Both the native selected meta epoch and the stored registry coordinate
	// must remain paired with the executing persisted header.
	if anchor > selected || stored < anchor || stored > selected {
		return epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}
	oldest := min(requiredAnchor, anchor)
	// The native storage reader checks the exact backfill for a same-shard
	// restart. A shuffled node first preflights the retained anchor and the
	// selected epoch's predecessor, before syncing its new destination.
	if requiredAnchor > e.startEpoch {
		oldest = min(oldest, requiredAnchor-1)
	}
	for epoch := selected; ; epoch-- {
		if err := e.checkNodesConfigForEpoch(epoch); err != nil {
			return err
		}
		if epoch == oldest {
			e.drwaOldestEpoch = &oldest
			return nil
		}
	}
}
