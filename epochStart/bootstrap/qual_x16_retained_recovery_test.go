package bootstrap

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/directoryhandler"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/latestData"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// Seed a synthetic committed record in native disk format. A fast-bootstrap
// snapshot alone has LastRound=0 and cannot exercise saved-epoch selection.
func TestQualX16RetainedRecoverySelection(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		source, destination   uint32
		configured, localOnly bool
		complete, stale       bool
	}{
		{name: "same_shard_missing", configured: true},
		{name: "shard_to_shard_missing", configured: true, destination: 1},
		{name: "shard_to_meta_missing", configured: true, destination: core.MetachainShardId},
		{name: "meta_to_shard_missing", configured: true, source: core.MetachainShardId},
		{name: "same_meta_missing", configured: true, source: core.MetachainShardId, destination: core.MetachainShardId},
		{name: "stale_shuffled", configured: true, destination: 1, stale: true},
		{name: "shard_complete", configured: true, complete: true},
		{name: "meta_complete", configured: true, source: core.MetachainShardId, destination: core.MetachainShardId, complete: true},
		{name: "ordinary_same_shard"},
		{name: "ordinary_shuffled", destination: 1},
		{name: "local_only_shard_missing", configured: true, localOnly: true},
		{name: "local_only_meta_missing", configured: true, localOnly: true, source: core.MetachainShardId, destination: core.MetachainShardId},
		{name: "local_only_shuffled", configured: true, localOnly: true, complete: true, destination: 1},
		{name: "local_only_shard_complete", configured: true, localOnly: true, complete: true},
		{name: "local_only_meta_complete", configured: true, localOnly: true, complete: true, source: core.MetachainShardId, destination: core.MetachainShardId},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc, crypto := createComponentsForEpochStart()
			cc.IntMarsh = &marshal.GogoProtoMarshalizer{}
			chainParams := cc.ChainParametersHandler().(*chainParameters.ChainParametersHandlerStub)
			chainParams.ChainParametersForEpochCalled = func(uint32) (config.ChainParametersByEpochConfig, error) {
				params := chainParams.CurrentChainParameters()
				params.RoundsPerEpoch = 10
				return params, nil
			}
			args := createMockEpochStartBootstrapArgs(cc, crypto)
			args.DRWAConfigured = tc.configured
			args.GeneralConfig.GeneralSettings.StartInEpochEnabled = !tc.localOnly
			args.GeneralConfig.BootstrapStorage.DB.Type = "LvlDBSerial"
			args.DestinationShardAsObserver = common.DisabledShardIDAsObserver
			args.RoundHandler = &mock.RoundHandlerStub{RoundIndex: 92}
			if tc.stale {
				args.RoundHandler = &mock.RoundHandlerStub{RoundIndex: 101}
			}
			registryFactory, err := nodesCoordinator.NewNodesCoordinatorRegistryFactory(cc.IntMarsh, 99999)
			require.NoError(t, err)
			args.NodesCoordinatorRegistryFactory = registryFactory
			root := t.TempDir()
			pubKey, err := crypto.PublicKey().ToByteArray()
			require.NoError(t, err)
			membership := &nodesCoordinator.EpochValidators{
				EligibleValidators: map[string][]*nodesCoordinator.SerializableValidator{
					strconv.FormatUint(uint64(tc.destination), 10): {{PubKey: pubKey, Chances: 1}},
				},
			}
			registry := &nodesCoordinator.NodesCoordinatorRegistry{
				CurrentEpoch: 9,
				EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"9": membership},
			}
			if tc.complete {
				registry.EpochsConfig["8"] = membership
			}
			seedQualX16RetainedStorage(t, args, root, tc.source, registry)

			provider, err := factory.NewBootstrapDataProvider(cc.IntMarsh)
			require.NoError(t, err)
			latest, err := latestData.NewLatestDataProvider(latestData.ArgsLatestDataProvider{
				GeneralConfig: args.GeneralConfig, BootstrapDataProvider: provider,
				DirectoryReader: directoryhandler.NewDirectoryReader(), ParentDir: root,
				DefaultEpochString: "Epoch", DefaultShardString: "Shard",
			})
			require.NoError(t, err)
			args.LatestStorageDataProvider = latest
			opener, err := factory.NewStorageUnitOpenHandler(factory.ArgsNewOpenStorageUnits{
				BootstrapDataProvider: provider, LatestStorageDataProvider: latest,
				DefaultEpochString: "Epoch", DefaultShardString: "Shard",
			})
			require.NoError(t, err)
			args.StorageUnitOpener = opener
			latestRecord, err := latest.Get()
			require.NoError(t, err)
			require.Equal(t, storage.LatestDataFromStorage{Epoch: 9, ShardID: tc.source, LastRound: 92, EpochStartRound: 90}, latestRecord)

			e, err := NewEpochStartBootstrap(args)
			require.NoError(t, err)
			t.Cleanup(e.closeTrieComponents)
			t.Cleanup(e.closeBootstrapHeartbeatSender)
			if tc.localOnly {
				params, errBootstrap := e.Bootstrap()
				if !tc.complete || tc.source != tc.destination {
					require.ErrorIs(t, errBootstrap, epochStart.ErrMissingNodesConfigForBootstrapEpoch)
					require.Equal(t, Parameters{}, params)
					return
				}
				require.NoError(t, errBootstrap)
				require.Equal(t, registry, params.NodesConfig)
				return
			}

			// An actual shuffled destination attempt reaches the native trie
			// factory error in this fixture. It must retain its ordinary result.
			cc.PathHdl = nil
			params, useNetwork, err := e.startFromSavedEpoch()
			if tc.configured && (!tc.complete || tc.stale) {
				require.NoError(t, err, "the network branch must handle a rejected local registry")
				require.True(t, useNetwork)
				require.Equal(t, Parameters{}, params)
				require.Equal(t, tc.source, e.baseData.shardId)
				stillSaved, err := latest.Get()
				require.NoError(t, err)
				require.Equal(t, latestRecord, stillSaved)
				return
			}
			if tc.destination != tc.source {
				require.ErrorIs(t, err, trie.ErrNilPathManager)
				require.False(t, useNetwork)
				return
			}
			require.NoError(t, err)
			require.False(t, useNetwork)
			require.Equal(t, registry, params.NodesConfig)
		})
	}
}

func seedQualX16RetainedStorage(
	t *testing.T, args ArgsEpochStartBootstrap, root string, source uint32, registry nodesCoordinator.NodesCoordinatorRegistryHandler,
) {
	t.Helper()
	db := args.GeneralConfig.BootstrapStorage.DB
	persisters, err := factory.NewPersisterFactory(db)
	require.NoError(t, err)
	persister, err := persisters.Create(filepath.Join(root, "Epoch_9", "Shard_"+core.GetShardIDString(source), db.FilePath))
	require.NoError(t, err)
	cacher, err := cache.NewLRUCache(16)
	require.NoError(t, err)
	unit, err := storageunit.NewStorageUnit(cacher, persister)
	require.NoError(t, err)
	defer func() { require.NoError(t, unit.Close()) }()

	m := args.CoreComponentsHolder.InternalMarshalizer()
	boot, err := bootstrapStorage.NewBootstrapStorer(m, unit)
	require.NoError(t, err)
	const registryKey, triggerKey = "fixture-registry", "fixture-trigger"
	saved := bootstrapStorage.BootstrapData{
		LastHeader:                 bootstrapStorage.BootstrapHeaderInfo{Epoch: 9, Nonce: 91, ShardId: source},
		NodesCoordinatorConfigKey:  []byte(registryKey),
		EpochStartTriggerConfigKey: []byte(triggerKey),
	}
	require.NoError(t, boot.Put(92, saved))
	require.NoError(t, boot.Put(93, saved))
	raw, err := args.NodesCoordinatorRegistryFactory.GetRegistryData(registry, 9)
	require.NoError(t, err)
	require.NoError(t, unit.Put([]byte(common.NodesCoordinatorRegistryKeyPrefix+registryKey), raw))
	meta := &block.MetaBlock{Epoch: 9, Round: 90, EpochStart: block.EpochStart{
		LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}, {ShardID: 1}},
	}}
	raw, err = m.Marshal(meta)
	require.NoError(t, err)
	require.NoError(t, unit.Put([]byte(core.EpochStartIdentifier(9)), raw))
	if source == core.MetachainShardId {
		trigger := epochStart.CreateMetaRegistryHandler(meta)
		require.NoError(t, trigger.SetCurrEpochStartRound(90))
		raw, err = m.Marshal(trigger)
	} else {
		trigger := epochStart.CreateShardRegistryHandler(&block.Header{})
		require.NoError(t, trigger.SetEpochStartRound(90))
		raw, err = m.Marshal(trigger)
	}
	require.NoError(t, err)
	require.NoError(t, unit.Put([]byte(common.TriggerRegistryKeyPrefix+triggerKey), raw))
}
