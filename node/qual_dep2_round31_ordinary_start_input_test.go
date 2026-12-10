package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	errorsMx "github.com/multiversx/mx-chain-go/errors"
	"github.com/stretchr/testify/require"
)

// Ordinary upstream startup still refuses a missing hardfork export.
// The real Start exits before any component or network provider starts;
// no DRWA identity, release, sealed role or node execution is used.
func TestDep2Round31OrdinaryStartRefusesMissingExportBeforeCleanup(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, common.DefaultDBPath)
	require.NoError(t, os.MkdirAll(db, 0700))
	marker := filepath.Join(db, "retained")
	require.NoError(t, os.WriteFile(marker, []byte("ordinary data"), 0600))
	cfg := &config.Configs{
		GeneralConfig:            &config.Config{},
		FlagsConfig:              &config.ContextFlagsConfig{WorkingDir: dir, DbDir: dir, CleanupStorage: true},
		ConfigurationPathsHolder: &config.ConfigurationPathsHolder{Nodes: filepath.Join(dir, "nodes.json")},
	}
	cfg.GeneralConfig.Hardfork.AfterHardFork = true
	cfg.GeneralConfig.Hardfork.ImportFolder = "absent-export"
	runner, err := NewNodeRunner(cfg)
	require.NoError(t, err)
	require.ErrorContains(t, runner.Start(), "cannot find "+common.NodesSetupJsonFileName+" in the export folder")
	raw, err := os.ReadFile(marker)
	require.NoError(t, err)
	require.Equal(t, "ordinary data", string(raw))
	require.NoDirExists(t, filepath.Join(dir, "absent-export"))
	require.False(t, runner.drwaOriginalCycleStarted.Load())
}

// The actual ordinary core factory rejects an unavailable hasher before
// network creation. The outer cycle must return that original error and
// must not create a DRWA continuation or otherwise mark the cycle begun.
func TestDep2Round31OrdinaryCycleCoreFailureBeforeNetwork(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Configs{
		GeneralConfig:            &config.Config{},
		FlagsConfig:              &config.ContextFlagsConfig{WorkingDir: dir, DbDir: dir},
		ConfigurationPathsHolder: &config.ConfigurationPathsHolder{},
		EpochConfig:              &config.EpochConfig{},
		RoundConfig:              &config.RoundConfig{},
		ImportDbConfig:           &config.ImportDbConfig{},
		RatingsConfig:            &config.RatingsConfig{},
		EconomicsConfig:          &config.EconomicsConfig{},
		NodesConfig:              &config.NodesConfig{},
	}
	cfg.GeneralConfig.Hasher.Type = "test-only unavailable ordinary hasher"
	runner, err := NewNodeRunner(cfg)
	require.NoError(t, err)
	stop, err := runner.executeOneComponentCreationCycle(nil)
	require.True(t, stop)
	require.ErrorIs(t, err, errorsMx.ErrCoreComponentsFactoryCreate)
	require.ErrorContains(t, err, errorsMx.ErrHasherCreation.Error())
	require.Nil(t, runner.drwaOriginalStartup)
	require.Nil(t, runner.drwaContinuation)
	require.False(t, runner.drwaOriginalCycleStarted.Load())
	require.NoDirExists(t, filepath.Join(dir, common.DefaultDBPath))
}
