package node

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/facade"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualX24ComponentCycleRefusesMissingEpochRegistry(t *testing.T) {
	const child = "DRWA_X24_CYCLE_READINESS_CHILD"
	if os.Getenv(child) != "1" {
		// Contain the network and storage components created before the
		// readiness check in the child, with no providers left in this test process.
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		args := []string{"-test.run=^" + t.Name() + "$", "-test.v"}
		if dir := flag.Lookup("test.gocoverdir"); dir != nil && dir.Value.String() != "" {
			args = append(args, "-test.gocoverdir="+dir.Value.String())
		}
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		require.Contains(t, string(out), "--- PASS: "+t.Name())
		return
	}

	runner, _ := qualR22SoftRestartFixture(t, config.DRWAStartupReleaseBinary{})
	role := runner.configs.FlagsConfig.WorkingDir
	cfg, err := testscommon.CreateTestConfigs(role, originalConfigsPath)
	require.NoError(t, err)
	cfg.FlagsConfig = runner.configs.FlagsConfig
	cfg.FlagsConfig.RestApiInterface = facade.DefaultRestPortOff
	cfg.DRWAInitialProgrammeStartup = runner.configs.DRWAInitialProgrammeStartup
	cfg.DRWAInitialProgrammeCompanion = runner.configs.DRWAInitialProgrammeCompanion
	cfg.GeneralConfig.GeneralSettings.ChainID = runner.configs.GeneralConfig.GeneralSettings.ChainID
	cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = runner.configs.GeneralConfig.GeneralSettings.DRWADeploymentIdentity
	cfg.GeneralConfig.GeneralSettings.StartInEpochEnabled = false
	cfg.GeneralConfig.StoragePruning.NumActivePersisters = 4
	cfg.GeneralConfig.NTPConfig.Hosts = nil
	// The empty local store supplies no retained registry for epoch one.
	cfg.GeneralConfig.EpochStartConfig.GenesisEpoch = 1
	cfg.ConfigurationPathsHolder.ValidatorKey = filepath.Join(role, "missing-validator.pem")
	cfg.MainP2pConfig.Node.Port = "0"
	cfg.MainP2pConfig.Node.Transports.TCP.ListenAddress = "/ip4/127.0.0.1/tcp/%d"
	cfg.MainP2pConfig.KadDhtPeerDiscovery.Enabled = false
	cfg.MainP2pConfig.KadDhtPeerDiscovery.InitialPeerList = nil
	cfg.PreferencesConfig.Preferences.FullArchive = false
	cfg.PreferencesConfig.Preferences.PreferredConnections = nil
	runner.configs = cfg
	require.NoError(t, ValidateDRWAStartupMode(cfg))

	stop, err := runner.executeOneComponentCreationCycle(make(chan endProcess.ArgEndProcess, 1))
	require.True(t, stop)
	require.ErrorIs(t, err, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
	require.True(t, runner.drwaOriginalCycleStarted.Load())
	require.Nil(t, runner.drwaContinuation)
	require.NoDirExists(t, filepath.Join(cfg.DRWAInitialProgrammeStartup.OriginalDatabasePath, drwa.DeploymentIdentityRecord))
}
