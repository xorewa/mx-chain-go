package node

import (
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	factoryMocks "github.com/multiversx/mx-chain-go/testscommon/factory"
	statusMocks "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
)

// Exercise the actual ordinary session snapshot owner with the shipped
// configuration files. Only the published ordinary filenames are selected;
// no node, network, protected configuration or key owner is involved.
func TestQualF3OrdinaryRunnerSessionSnapshot(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Clean(originalConfigsPath)
	input := func(name string) string { return filepath.Join(source, name) }
	paths := &config.ConfigurationPathsHolder{
		ApiRoutes: input("api.toml"), MainConfig: input("config.toml"),
		Economics: input("economics.toml"), Epoch: input("enableEpochs.toml"),
		RoundActivation: input("enableRounds.toml"), External: input("external.toml"),
		Genesis: input("genesis.json"), SmartContracts: input("genesisSmartContracts.json"),
		Nodes: input("nodesSetup.json"), MainP2p: input("p2p.toml"),
		FullArchiveP2p: input("fullArchiveP2P.toml"), Preferences: input("prefs.toml"),
		Ratings: input("ratings.toml"), SystemSC: input("systemSmartContractsConfig.toml"),
		GasScheduleDirectoryName: input("gasSchedules"),
	}
	expected := make(map[string][]byte)
	for _, name := range []string{
		"api.toml", "config.toml", "economics.toml", "enableEpochs.toml",
		"enableRounds.toml", "external.toml", "genesis.json", "genesisSmartContracts.json",
		"nodesSetup.json", "p2p.toml", "fullArchiveP2P.toml", "prefs.toml",
		"ratings.toml", "systemSmartContractsConfig.toml",
	} {
		raw, err := os.ReadFile(input(name))
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		expected[name] = raw
	}
	schedules, err := os.ReadDir(paths.GasScheduleDirectoryName)
	require.NoError(t, err)
	require.NotEmpty(t, schedules)
	for _, entry := range schedules {
		require.False(t, entry.IsDir())
		name := filepath.Join("gasSchedules", entry.Name())
		raw, readErr := os.ReadFile(input(name))
		require.NoError(t, readErr)
		require.NotEmpty(t, raw)
		expected[name] = raw
	}
	ratings := &testscommon.RatingsInfoMock{
		MetaRatingsStepDataProperty:  qualSP218RatingsDisplay{2, -3, 4, -5},
		ShardRatingsStepDataProperty: qualSP218RatingsDisplay{6, -7, 8, -9},
	}
	ratingReads := 0
	core := &factoryMocks.CoreComponentsHolderStub{
		RatingsDataCalled: func() process.RatingsInfoHandler {
			ratingReads++
			return ratings
		},
	}
	runner := &nodeRunner{configs: &config.Configs{ConfigurationPathsHolder: paths}}
	stats := filepath.Join(dir, common.DefaultStatsPath)

	for i, session := range []string{"ordinary session\ninitial configuration snapshot\n", "ordinary session\n"} {
		runner.logSessionInformation(dir, session, core)
		require.Equal(t, i+1, ratingReads)
		got := make(map[string][]byte)
		require.NoError(t, filepath.WalkDir(stats, func(name string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			relative, relErr := filepath.Rel(stats, name)
			if relErr != nil {
				return relErr
			}
			raw, readErr := os.ReadFile(name)
			if readErr != nil {
				return readErr
			}
			got[relative] = raw
			return nil
		}))
		require.Equal(t, []byte(session), got["session.info"])
		delete(got, "session.info")
		require.Equal(t, expected, got)
	}
	// The snapshot is a copy, not a move or rewrite of the shipped inputs.
	for name, want := range expected {
		original, readErr := os.ReadFile(input(name))
		require.NoError(t, readErr)
		require.Equal(t, want, original, name)
	}
}

func TestQualF3OrdinaryRunnerStorageCleanupLifecycle(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, common.DefaultDBPath)
	require.NoError(t, os.MkdirAll(filepath.Join(db, "epoch_0"), 0700))
	saved := filepath.Join(db, "epoch_0", "ordinary-data")
	record := []byte("ordinary local storage fixture")
	require.NoError(t, os.WriteFile(saved, record, 0600))
	stats := filepath.Join(dir, common.DefaultStatsPath)
	require.NoError(t, os.MkdirAll(stats, 0700))
	snapshot := filepath.Join(stats, "session.info")
	require.NoError(t, os.WriteFile(snapshot, record, 0600))

	require.NoError(t, cleanupStorageIfNecessary(dir, false))
	actual, err := os.ReadFile(saved)
	require.NoError(t, err)
	require.Equal(t, record, actual)
	require.NoError(t, cleanupStorageIfNecessary(dir, true))
	require.NoDirExists(t, db)
	// Normal repeated cleanup is harmless and leaves the independent
	// ordinary session snapshot intact.
	require.NoError(t, cleanupStorageIfNecessary(dir, true))
	actual, err = os.ReadFile(snapshot)
	require.NoError(t, err)
	require.Equal(t, record, actual)
}

// Ordinary full-archive preferences affect startup presentation only. The
// existing metrics sink receives these fields without constructing a node,
// opening storage, or starting a listener.
func TestQualF3OrdinaryRunnerArchiveInitialMetrics(t *testing.T) {
	economics := &economicsmocks.EconomicsHandlerMock{
		MinGasPriceCalled:               func() uint64 { return 1000000000 },
		MinGasLimitCalled:               func() uint64 { return 50000 },
		MaxGasLimitPerTxCalled:          func() uint64 { return 600000000 },
		RewardsTopUpGradientPointCalled: func() *big.Int { return big.NewInt(123) },
		RewardsTopUpFactorCalled:        func() float64 { return 0.25 },
		GasPriceModifierCalled:          func() float64 { return 0.01 },
	}
	coreComponents := &factoryMocks.CoreComponentsHolderStub{
		ChainIDCalled:       func() string { return "ordinary-fixture" },
		EconomicsDataCalled: func() process.EconomicsDataHandler { return economics },
	}
	for _, fullArchive := range []bool{false, true} {
		gotStrings := make(map[string]string)
		gotNumbers := make(map[string]uint64)
		status := &factoryMocks.StatusCoreComponentsStub{
			AppStatusHandlerField: &statusMocks.AppStatusHandlerStub{
				SetStringValueHandler: func(key, value string) { gotStrings[key] = value },
				SetUInt64ValueHandler: func(key string, value uint64) { gotNumbers[key] = value },
			},
		}
		runner := &nodeRunner{configs: &config.Configs{
			PreferencesConfig: &config.Preferences{Preferences: config.PreferencesConfig{
				NodeDisplayName: "ordinary observer", RedundancyLevel: 2, FullArchive: fullArchive,
			}},
		}}
		runner.setMetricsAtInit(status, coreComponents)
		wantStrings := map[string]string{
			common.MetricNodeDisplayName:           "ordinary observer",
			common.MetricRedundancyLevel:           "2",
			common.MetricRedundancyIsMainActive:    common.MetricValueNA,
			common.MetricRedundancyStepInReason:    "",
			common.MetricChainId:                   "ordinary-fixture",
			common.MetricRewardsTopUpGradientPoint: "123",
			common.MetricTopUpFactor:               "0.25",
			common.MetricGasPriceModifier:          "0.01",
		}
		if fullArchive {
			wantStrings[common.MetricPeerType] = core.ObserverPeer.String()
			wantStrings[common.MetricPeerSubType] = core.FullHistoryObserver.String()
		}
		require.Equal(t, wantStrings, gotStrings)
		require.Equal(t, map[string]uint64{
			common.MetricGasPerDataByte:         0,
			common.MetricMinGasPrice:            1000000000,
			common.MetricMinGasLimit:            50000,
			common.MetricExtraGasLimitRelayedTx: 50000,
			common.MetricExtraGasLimitGuardedTx: 0,
			common.MetricMaxGasPerTransaction:   600000000,
		}, gotNumbers)
	}
}
