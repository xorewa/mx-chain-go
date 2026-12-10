package bootstrap

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/update"
	"github.com/stretchr/testify/require"
)

func TestQualR38DRWAShardHistoryNativeTimeoutDoesNotPublish(t *testing.T) {
	cc, crypto := createComponentsForEpochStart()
	e, err := NewEpochStartBootstrap(createMockEpochStartBootstrapArgs(cc, crypto))
	require.NoError(t, err)
	previous := &block.MetaBlock{Epoch: 2, EpochStart: block.EpochStart{
		LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}},
		Economics:            block.Economics{PrevEpochStartHash: []byte("native historical header coordinate")},
	}}
	previousHash, err := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), previous)
	require.NoError(t, err)
	e.prevEpochStartMeta = previous
	e.epochStartMeta = &block.MetaBlock{Epoch: 3, EpochStart: block.EpochStart{
		LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}},
		Economics:            block.Economics{PrevEpochStartHash: previousHash},
	}}
	original := &nodesCoordinator.NodesCoordinatorRegistry{
		CurrentEpoch: 3,
		EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"2": {}, "3": {}},
	}
	e.nodesConfig = original
	before, err := json.Marshal(original)
	require.NoError(t, err)
	handler := e.nodesConfigHandler
	assertUnchanged := func() {
		t.Helper()
		require.Same(t, original, e.nodesConfig)
		require.Equal(t, handler, e.nodesConfigHandler)
		after, marshalErr := json.Marshal(e.nodesConfig)
		require.NoError(t, marshalErr)
		require.Equal(t, before, after)
	}
	e.headersSyncer = &epochStartMocks.HeadersByHashSyncerStub{
		SyncMissingHeadersByHashCalled: func(shards []uint32, hashes [][]byte, _ context.Context) error {
			require.Equal(t, []uint32{core.MetachainShardId}, shards)
			require.Equal(t, [][]byte{previous.EpochStart.Economics.PrevEpochStartHash}, hashes)
			return update.ErrTimeIsOut
		},
	}
	blocks, err := e.completeDRWAShardHistory(2, nil)
	require.ErrorIs(t, err, update.ErrTimeIsOut)
	require.Nil(t, blocks)
	require.Same(t, original, e.nodesConfig)
	require.Len(t, original.GetEpochsConfig(), 2)
	assertUnchanged()

	// Header service completed but no historical header was returned.
	e.headersSyncer = &epochStartMocks.HeadersByHashSyncerStub{
		GetHeadersCalled: func() (map[string]data.HeaderHandler, error) { return nil, nil },
	}
	blocks, err = e.completeDRWAShardHistory(2, nil)
	require.ErrorIs(t, err, epochStart.ErrMissingHeader)
	require.Nil(t, blocks)
	require.Same(t, original, e.nodesConfig)
	require.Len(t, original.GetEpochsConfig(), 2)
	assertUnchanged()

	// Ordinary native I/O errors are returned unchanged.
	e.headersSyncer = &epochStartMocks.HeadersByHashSyncerStub{
		GetHeadersCalled: func() (map[string]data.HeaderHandler, error) { return nil, update.ErrTimeIsOut },
	}
	_, err = e.syncDRWAOlderEpochStart(time.Second)
	require.ErrorIs(t, err, update.ErrTimeIsOut)
	require.Same(t, original, e.nodesConfig)
	assertUnchanged()

	// The current-anchor path requires no additional historical fetch.
	blocks, err = e.completeDRWAShardHistory(3, nil)
	require.NoError(t, err)
	require.Nil(t, blocks)
	require.Same(t, original, e.nodesConfig)
	assertUnchanged()

	// Existing retained sets are not rebuilt.
	original.EpochsConfig["1"] = &nodesCoordinator.EpochValidators{}
	before, err = json.Marshal(original)
	require.NoError(t, err)
	blocks, err = e.completeDRWAShardHistory(2, nil)
	require.NoError(t, err)
	require.Nil(t, blocks)
	require.Same(t, original, e.nodesConfig)
	assertUnchanged()

	e.nodesConfig = nil
	_, err = e.completeDRWAShardHistory(2, nil)
	require.ErrorIs(t, err, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	require.Nil(t, e.nodesConfig)
	require.Equal(t, handler, e.nodesConfigHandler)
}

func TestQualR38DRWALocalRegistryCoordinates(t *testing.T) {
	e := &epochStartBootstrap{}
	require.ErrorIs(t, e.checkDRWALocalRegistry(), epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	registry := &nodesCoordinator.NodesCoordinatorRegistry{
		CurrentEpoch: 2,
		EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"3": {}},
	}
	e.nodesConfig = registry
	e.baseData.lastEpoch = 3
	e.drwaPersistedAnchor = 2
	require.ErrorIs(t, e.checkDRWALocalRegistry(), epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	registry.EpochsConfig["2"] = &nodesCoordinator.EpochValidators{}
	require.ErrorIs(t, e.checkDRWALocalRegistry(), epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	registry.EpochsConfig["1"] = &nodesCoordinator.EpochValidators{}
	require.NoError(t, e.checkDRWALocalRegistry())
	e.drwaPersistedAnchor = 4
	require.ErrorIs(t, e.checkDRWALocalRegistry(), epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	e.drwaPersistedAnchor = 1
	require.ErrorIs(t, e.checkDRWALocalRegistry(), epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	registry.CurrentEpoch = 0
	e.baseData.lastEpoch = 0
	e.drwaPersistedAnchor = 0
	registry.EpochsConfig["0"] = &nodesCoordinator.EpochValidators{}
	require.NoError(t, e.checkDRWALocalRegistry())
}

// Component-level storage reader checks; the real network test independently
// proves the native registry writer and decoder against upstream-produced data.
func TestQualR38DRWALocalStorageSelection(t *testing.T) {
	cc, crypto := createComponentsForEpochStart()
	args := createMockEpochStartBootstrapArgs(cc, crypto)
	args.DRWAConfigured = true
	args.GeneralConfig.GeneralSettings.StartInEpochEnabled = false
	args.DestinationShardAsObserver = 0
	args.LatestStorageDataProvider = &mock.LatestStorageDataProviderStub{
		GetCalled: func() (storage.LatestDataFromStorage, error) {
			return storage.LatestDataFromStorage{Epoch: 3, ShardID: 0, LastRound: 33}, nil
		},
	}
	round, err := json.Marshal(&bootstrapStorage.RoundNum{Num: 33})
	require.NoError(t, err)
	boot, err := json.Marshal(&bootstrapStorage.BootstrapData{
		LastHeader:                bootstrapStorage.BootstrapHeaderInfo{Epoch: 2, ShardId: 0},
		NodesCoordinatorConfigKey: []byte("registry"), LastRound: 32,
	})
	require.NoError(t, err)
	meta, err := json.Marshal(&block.MetaBlock{Epoch: 3, EpochStart: block.EpochStart{
		LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}, {ShardID: 1}},
	}})
	require.NoError(t, err)
	registry := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: 2, EpochsConfig: map[string]*nodesCoordinator.EpochValidators{
		"1": {}, "2": {}, "3": {},
	}}
	storer := &storageStubs.StorerStub{
		GetCalled: func(key []byte) ([]byte, error) {
			switch string(key) {
			case common.HighestRoundFromBootStorage:
				return round, nil
			case "33":
				return boot, nil
			default:
				return nil, storage.ErrKeyNotFound
			}
		},
		SearchFirstCalled: func(key []byte) ([]byte, error) {
			switch string(key) {
			case common.NodesCoordinatorRegistryKeyPrefix + "registry":
				return json.Marshal(registry)
			case core.EpochStartIdentifier(3):
				return meta, nil
			default:
				return nil, storage.ErrKeyNotFound
			}
		},
	}
	args.StorageUnitOpener = &storageStubs.UnitOpenerStub{
		GetMostRecentStorageUnitCalled: func(config.DBConfig) (storage.Storer, error) { return storer, nil },
	}
	// DRWA uses the persisted current and predecessor; the local bootstrap
	// path alone does not construct sets or manufacture a genesis epoch.
	makeBootstrap := func() *epochStartBootstrap {
		provider, err := NewEpochStartBootstrap(args)
		require.NoError(t, err)
		return provider
	}
	got, err := makeBootstrap().Bootstrap()
	require.NoError(t, err)
	require.EqualValues(t, 3, got.Epoch)
	require.EqualValues(t, 0, got.SelfShardId)
	require.Equal(t, registry, got.NodesConfig)
	// Exercise the native fast-start retained-epoch selector independently
	// of the local-only dispatcher, using the same backing-store fixture.
	fast := makeBootstrap()
	fast.initializeFromLocalStorage()
	gotFast, err := fast.prepareEpochFromStorage()
	require.NoError(t, err)
	require.Equal(t, got, gotFast)
	delete(registry.EpochsConfig, "1")
	missing := makeBootstrap()
	missing.initializeFromLocalStorage()
	_, err = missing.prepareEpochFromStorage()
	require.ErrorIs(t, err, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	_, err = makeBootstrap().Bootstrap()
	require.ErrorIs(t, err, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	registry.EpochsConfig["1"] = &nodesCoordinator.EpochValidators{}
	// Existing ordinary same-shard behavior is independent of the DRWA
	// check even when a historical predecessor isn't needed by that path.
	args.DRWAConfigured = false
	delete(registry.EpochsConfig, "1")
	ordinary, err := makeBootstrap().Bootstrap()
	require.NoError(t, err)
	require.EqualValues(t, 3, ordinary.Epoch)
	require.Equal(t, registry, ordinary.NodesConfig)

	// A native persisted validator membership selects another shard.
	// Local-only DRWA cannot authenticate that new destination; ordinary
	// startup retains the upstream restart-from-genesis behaviour.
	pubKey, err := crypto.PublicKey().ToByteArray()
	require.NoError(t, err)
	registry.EpochsConfig["3"].EligibleValidators = map[string][]*nodesCoordinator.SerializableValidator{
		"1": {{PubKey: pubKey, Chances: 1}},
	}
	registry.EpochsConfig["1"] = &nodesCoordinator.EpochValidators{}
	args.DRWAConfigured = true
	args.DestinationShardAsObserver = common.DisabledShardIDAsObserver
	refused, err := makeBootstrap().Bootstrap()
	require.ErrorIs(t, err, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
	require.Equal(t, Parameters{}, refused)
	args.DRWAConfigured = false
	ordinaryShuffled, err := makeBootstrap().Bootstrap()
	require.NoError(t, err)
	require.Zero(t, ordinaryShuffled.Epoch)
	require.EqualValues(t, 1, ordinaryShuffled.SelfShardId)
	require.Equal(t, registry, ordinaryShuffled.NodesConfig)
}
