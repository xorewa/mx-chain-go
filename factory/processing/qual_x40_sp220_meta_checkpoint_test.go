package processing_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory"
	bootstrapComp "github.com/multiversx/mx-chain-go/factory/bootstrap"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage/cache"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

func TestQualX40SP220MetachainProcessRestartFromPersistedCheckpoint(t *testing.T) {
	coordinator := mock.NewMultiShardsCoordinatorMock(2)
	coordinator.CurrentShard = core.MetachainShardId
	args := components.GetProcessComponentsFactoryArgs(coordinator)
	// Reuse the installed metachain process fixture's native account owner:
	// each genesis node wallet is funded by exactly the configured node price.
	fundGenesisWallets(t, args)
	for _, part := range []any{args.BootstrapComponents, args.StatusComponents, args.StatusCoreComponents,
		args.State, args.Data, args.Network, args.Crypto, args.CoreData} {
		part := part
		t.Cleanup(func() {
			if closer, ok := part.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		})
	}
	args.FlagsConfig.WorkingDir = t.TempDir()
	args.Config.SmartContractsStorage = config.StorageConfig{
		Cache: config.CacheConfig{Capacity: 10, Type: string(storageunit.LRUCache)},
		DB:    config.DBConfig{FilePath: "compiled", Type: string(storageunit.LvlDBSerial), BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 10},
	}
	firstFactory, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	first, err := processComp.NewManagedProcessComponents(firstFactory)
	require.NoError(t, err)
	require.NoError(t, first.Create())
	firstHook := first.BlockchainHook().(*hooks.BlockChainHookImpl)
	codeHash := bytes.Repeat([]byte{0x70}, 32)
	firstHook.SaveCompiledCode(codeHash, []byte("old generation"))

	// X74's restart check rejects genesis-only reload. Persist the native
	// bootstrap record and its two referenced registries in the on-disk layout
	// before constructing the replacement bootstrap and process factories.
	bootCfg := config.DBConfig{FilePath: "BootstrapData", Type: string(storageunit.LvlDBSerial), BatchDelaySeconds: 1, MaxBatchSize: 10, MaxOpenFiles: 10}
	bootPath := filepath.Join(args.FlagsConfig.WorkingDir, common.DefaultDBPath, args.CoreData.ChainID(), "Epoch_1", "Shard_metachain", bootCfg.FilePath)
	pf, err := storageFactory.NewPersisterFactory(bootCfg)
	require.NoError(t, err)
	persister, err := pf.Create(bootPath)
	require.NoError(t, err)
	lru, err := cache.NewLRUCache(10)
	require.NoError(t, err)
	unit, err := storageunit.NewStorageUnit(lru, persister)
	require.NoError(t, err)
	boot, err := bootstrapStorage.NewBootstrapStorer(args.CoreData.InternalMarshalizer(), unit)
	require.NoError(t, err)
	header := &block.MetaBlock{Epoch: 1, Round: 10, Nonce: 1, ChainID: []byte(args.CoreData.ChainID())}
	headerHash, err := core.CalculateHash(args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), header)
	require.NoError(t, err)
	checkpoint := bootstrapStorage.BootstrapData{
		LastHeader:             bootstrapStorage.BootstrapHeaderInfo{ShardId: core.MetachainShardId, Epoch: 1, Nonce: 1, Hash: headerHash},
		HighestFinalBlockNonce: 1, NodesCoordinatorConfigKey: []byte("nodes"), EpochStartTriggerConfigKey: []byte("trigger"),
	}
	require.NoError(t, boot.Put(9, checkpoint))
	require.NoError(t, boot.Put(10, checkpoint))
	require.Equal(t, int64(10), boot.GetHighestRound())
	for _, entry := range []struct {
		key   string
		value any
	}{
		{common.TriggerRegistryKeyPrefix + "trigger", &block.MetaTriggerRegistry{Epoch: 1, CurrEpochStartRound: 10}},
		{core.EpochStartIdentifier(1), header},
	} {
		raw, marshalErr := args.CoreData.InternalMarshalizer().Marshal(entry.value)
		require.NoError(t, marshalErr)
		require.NoError(t, unit.Put([]byte(entry.key), raw))
	}
	registry, err := json.Marshal(&nodesCoordinator.NodesCoordinatorRegistry{})
	require.NoError(t, err)
	require.NoError(t, unit.Put([]byte(common.NodesCoordinatorRegistryKeyPrefix+"nodes"), registry))
	require.NoError(t, unit.Close())
	require.NoError(t, first.Close())

	provider, err := storageFactory.NewBootstrapDataProvider(args.CoreData.InternalMarshalizer())
	require.NoError(t, err)
	loaded, opened, err := provider.LoadForPath(pf, bootPath)
	require.NoError(t, err)
	require.Equal(t, uint32(1), loaded.LastHeader.Epoch)
	require.Equal(t, int64(9), loaded.LastRound)
	require.Equal(t, headerHash, loaded.LastHeader.Hash)
	require.NoError(t, opened.Close())

	require.NoError(t, args.Network.(interface{ Close() error }).Close())
	require.NoError(t, args.Data.(interface{ Close() error }).Close())
	nextCore := components.GetCoreComponents()
	nextCrypto := components.GetCryptoComponents(nextCore)
	nextNetwork := components.GetNetworkComponents(nextCrypto)
	nextData := components.GetDataComponents(nextCore, coordinator)
	next := components.GetProcessArgs(coordinator, nextCore, nextData, nextCrypto, args.State, nextNetwork)
	for _, part := range []any{next.BootstrapComponents, next.StatusComponents, next.StatusCoreComponents,
		next.Data, next.Network, next.Crypto, next.CoreData} {
		part := part
		t.Cleanup(func() {
			if closer, ok := part.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		})
	}
	bootArgs := components.GetBootStrapFactoryArgs()
	bootArgs.CoreComponents, bootArgs.CryptoComponents, bootArgs.NetworkComponents = nextCore, nextCrypto, nextNetwork
	bootArgs.StatusCoreComponents = next.StatusCoreComponents
	bootArgs.WorkingDir = args.FlagsConfig.WorkingDir
	bootArgs.Config.BootstrapStorage.DB = bootCfg
	bootArgs.Config.GeneralSettings.StartInEpochEnabled = false
	bootArgs.PrefConfig.Preferences.DestinationShardAsObserver = common.MetachainShardName
	bootFactory, err := bootstrapComp.NewBootstrapComponentsFactory(bootArgs)
	require.NoError(t, err)
	managedBoot, err := bootstrapComp.NewManagedBootstrapComponents(bootFactory)
	require.NoError(t, err)
	require.NoError(t, managedBoot.Create())
	t.Cleanup(func() { require.NoError(t, managedBoot.Close()) })
	require.Equal(t, uint32(1), managedBoot.EpochBootstrapParams().Epoch())
	require.Equal(t, core.MetachainShardId, managedBoot.ShardCoordinator().SelfId())
	next.BootstrapComponents = managedBoot
	next.FlagsConfig.WorkingDir = args.FlagsConfig.WorkingDir
	next.Config.SmartContractsStorage = args.Config.SmartContractsStorage
	secondFactory, err := processComp.NewProcessComponentsFactory(next)
	require.NoError(t, err)
	second, err := processComp.NewManagedProcessComponents(secondFactory)
	require.NoError(t, err)
	require.NoError(t, second.Create())
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	found, code := second.BlockchainHook().(*hooks.BlockChainHookImpl).GetCompiledCode(codeHash)
	require.False(t, found)
	require.Nil(t, code)
	var _ factory.ProcessComponentsHandler = second
}
