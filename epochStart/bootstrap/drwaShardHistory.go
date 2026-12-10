package bootstrap

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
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

// completeDRWAShardHistory runs before any shard bootstrap registry is
// persisted. The selected native anchor, not the destination's guessed epoch,
// determines whether a third native epoch is needed.
func (e *epochStartBootstrap) completeDRWAShardHistory(anchor uint32, imported []drwaBootstrapPeerSource) ([]*block.MiniBlock, error) {
	if check.IfNil(e.epochStartMeta) || e.nodesConfig == nil {
		return nil, epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}
	current := e.epochStartMeta.GetEpoch()
	if current <= e.startEpoch || anchor != current-1 || anchor <= e.startEpoch {
		return nil, nil
	}
	required := anchor - 1
	if _, present := e.nodesConfig.GetEpochsConfig()[strconv.FormatUint(uint64(required), 10)]; present {
		return nil, nil
	}
	source := drwaBootstrapPeerSource{timeout: DefaultTimeToWaitForRequestedData}
	if len(imported) != 0 {
		source = imported[0]
	}
	older, err := e.syncDRWAOlderEpochStart(source.timeout)
	if err != nil {
		return nil, err
	}

	// The native status owner is temporary. Process all three in native
	// ascending order; publish only after every native operation succeeds.
	pubKey, err := e.cryptoComponentsHolder.PublicKey().ToByteArray()
	if err != nil {
		return nil, err
	}
	status, err := e.newNativeValidatorStatus(pubKey)
	if err != nil {
		return nil, err
	}
	headers := []data.HeaderHandler{older, e.prevEpochStartMeta, e.epochStartMeta}
	if source.prepare != nil {
		for index, header := range headers {
			headers[index] = header.ShallowClone()
			if err = source.prepare(headers[index]); err != nil {
				return nil, err
			}
		}
	}

	oldestBlocks, err := status.processValidatorChangesFor(headers[0])
	if err != nil {
		return nil, err
	}
	registry, destination, recentBlocks, err := status.NodesConfigFromMetaBlock(headers[2], headers[1])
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

	// Existing native sets must not change or disappear as a result of
	// obtaining the historical set.
	newEpochs := registry.GetEpochsConfig()
	for epoch, old := range e.nodesConfig.GetEpochsConfig() {
		if !reflect.DeepEqual(old, newEpochs[epoch]) {
			return nil, fmt.Errorf("%w: epoch %s", epochStart.ErrMissingNodesConfigForBootstrapEpoch, epoch)
		}
	}
	if _, ok := newEpochs[strconv.FormatUint(uint64(required), 10)]; !ok {
		return nil, epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}

	e.nodesConfig = registry
	e.nodesConfigHandler = status
	return append(oldestBlocks, recentBlocks...), nil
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
	olderHash := e.prevEpochStartMeta.GetEpochStartHandler().GetEconomicsHandler().GetPrevEpochStartHash()
	if len(olderHash) == 0 {
		return nil, process.ErrNilPreviousBlockHash
	}
	if check.IfNil(e.headersSyncer) {
		return nil, epochStart.ErrNilHeadersSyncer
	}
	e.headersSyncer.ClearFields()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err = e.headersSyncer.SyncMissingHeadersByHash([]uint32{core.MetachainShardId}, [][]byte{olderHash}, ctx); err != nil {
		return nil, err
	}
	headers, err := e.headersSyncer.GetHeaders()
	if err != nil {
		return nil, err
	}
	older, ok := headers[string(olderHash)].(data.MetaHeaderHandler)
	if !ok || check.IfNil(older) {
		return nil, epochStart.ErrMissingHeader
	}
	if !older.IsStartOfEpochBlock() || older.GetEpoch() != e.prevEpochStartMeta.GetEpoch()-1 {
		return nil, epochStart.ErrNotEpochStartBlock
	}
	calculated, err := core.CalculateHash(marshalizer, hasher, older)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(calculated, olderHash) {
		return nil, process.ErrBlockHashDoesNotMatch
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
	if anchor > selected || selected-anchor > 1 || stored < anchor || stored > selected {
		return epochStart.ErrMissingNodesConfigForBootstrapEpoch
	}
	if err := e.checkNodesConfigForEpoch(selected); err != nil {
		return err
	}
	if err := e.checkNodesConfigForEpoch(anchor); err != nil {
		return err
	}
	if requiredAnchor > e.startEpoch {
		return e.checkNodesConfigForEpoch(requiredAnchor - 1)
	}
	return nil
}
