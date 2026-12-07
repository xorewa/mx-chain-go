package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	historyFactory "github.com/multiversx/mx-chain-go/dblookupext/factory"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	poolMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Exercise actual ordinary config consumption, from selected public files and
// native flag application to the real lookup repository and storage reads.
// Independent component constructions are not live role transitions or a
// qualification of the selected localnet package.
func TestQualSP219OrdinaryHistoryConsumer(t *testing.T) {
	shipped, err := os.ReadFile("config/config.toml")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ordinary-main.toml")
	require.NoError(t, os.WriteFile(path, shipped, 0600))
	prefs := []byte(`[Preferences]
OverridableConfigTomlValues = [
    { File = "config.toml", Path = "DbLookupExtensions.Enabled", Value = true }
]
`)
	prefsPath := filepath.Join(filepath.Dir(path), "ordinary-prefs.toml")
	require.NoError(t, os.WriteFile(prefsPath, prefs, 0600))
	loaded, err := common.LoadMainConfig(path)
	require.NoError(t, err)
	require.False(t, loaded.DbLookupExtensions.Enabled)

	store := dataRetriever.NewChainStorer()
	for _, unit := range []dataRetriever.UnitType{
		dataRetriever.ESDTSuppliesUnit, dataRetriever.TxLogsUnit,
		dataRetriever.MiniBlockUnit, dataRetriever.RoundHdrHashDataUnit,
		dataRetriever.MiniblocksMetadataUnit, dataRetriever.EpochByHashUnit,
		dataRetriever.MiniblockHashByTxHashUnit, dataRetriever.ResultsHashesByTxHashUnit,
	} {
		cacher, cacheErr := cache.NewLRUCache(10)
		require.NoError(t, cacheErr)
		storer, storageErr := storageunit.NewStorageUnit(cacher, database.NewMemDB())
		require.NoError(t, storageErr)
		store.AddStorer(unit, storer)
	}
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })

	codec := &marshal.GogoProtoMarshalizer{}
	hash := sha256.NewSha256().Compute("ordinary history data fixture")
	const epoch uint32 = 5
	raw, err := codec.Marshal(&dblookupext.EpochByHash{Epoch: epoch})
	require.NoError(t, err)
	require.NoError(t, store.Put(dataRetriever.EpochByHashUnit, hash, raw))

	for _, tc := range []struct {
		name, mode            string
		preferLookup, enabled bool
	}{
		{name: "default"},
		{name: "selected_preference", preferLookup: true, enabled: true},
		{name: "lookup_observer", mode: "db-lookup-extension", enabled: true},
		{name: "fresh_default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := cli.NewApp()
			app.Flags = getFlags()
			invocations := 0
			app.Action = func(ctx *cli.Context) error {
				invocations++
				log := logger.GetOrCreate("qual-ordinary-history-consumer")
				cfg, loadErr := readConfigs(ctx, log)
				require.NoError(t, loadErr)
				require.Equal(t, path, cfg.ConfigurationPathsHolder.MainConfig)
				require.False(t, cfg.GeneralConfig.DbLookupExtensions.Enabled)
				if tc.preferLookup {
					require.Equal(t, prefsPath, cfg.ConfigurationPathsHolder.Preferences)
				}
				require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
				require.Equal(t, tc.preferLookup, cfg.GeneralConfig.DbLookupExtensions.Enabled)
				require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
				require.Equal(t, tc.enabled, cfg.GeneralConfig.DbLookupExtensions.Enabled)

				factory, factoryErr := historyFactory.NewHistoryRepositoryFactory(&historyFactory.ArgsHistoryRepositoryFactory{
					SelfShardID:              0,
					Config:                   cfg.GeneralConfig.DbLookupExtensions,
					Store:                    store,
					Marshalizer:              codec,
					Hasher:                   sha256.NewSha256(),
					Uint64ByteSliceConverter: uint64ByteSlice.NewBigEndianConverter(),
					DataPool:                 &poolMock.PoolsHolderMock{},
				})
				require.NoError(t, factoryErr)
				repository, createErr := factory.Create()
				require.NoError(t, createErr)
				require.Equal(t, tc.enabled, repository.IsEnabled())
				if tc.enabled {
					readEpoch, readErr := repository.GetEpochByHash(hash)
					require.NoError(t, readErr)
					require.Equal(t, epoch, readEpoch)
				}
				return nil
			}
			args := []string{"ordinary-history-consumer", "--config", path}
			if tc.preferLookup {
				args = append(args, "--config-preferences", prefsPath)
			}
			if tc.mode != "" {
				args = append(args, "--destination-shard-as-observer", "0", "--operation-mode", tc.mode)
			}
			require.NoError(t, app.Run(args))
			require.Equal(t, 1, invocations)
		})
	}
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, shipped, after)
	afterPrefs, err := os.ReadFile(prefsPath)
	require.NoError(t, err)
	require.Equal(t, prefs, afterPrefs)
	stored, err := store.Get(dataRetriever.EpochByHashUnit, hash)
	require.NoError(t, err)
	require.Equal(t, raw, stored)
}
