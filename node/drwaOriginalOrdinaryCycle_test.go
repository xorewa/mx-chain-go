package node

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationOrdinaryCycleStartsAndStops(t *testing.T) {
	root := t.TempDir()
	cfg, err := testscommon.CreateTestConfigs(root, originalConfigsPath)
	require.NoError(t, err)
	cfg.FlagsConfig.UseHealthService = true
	cfg.GeneralConfig.GeneralSettings.StartInEpochEnabled = false
	cfg.GeneralConfig.NTPConfig.Hosts = nil
	cfg.MainP2pConfig.KadDhtPeerDiscovery.Enabled = false
	cfg.FullArchiveP2pConfig.KadDhtPeerDiscovery.Enabled = false
	cfg.ConfigurationPathsHolder.ValidatorKey = x20EphemeralValidator(t, root)
	runner, err := NewNodeRunner(cfg)
	require.NoError(t, err)
	stops := make(chan endProcess.ArgEndProcess, 1)
	// The buffered native stop is consumed after the real startup completes.
	stops <- endProcess.ArgEndProcess{Reason: "ordinary test requested shutdown"}
	stop, err := runner.executeOneComponentCreationCycle(stops)
	require.NoError(t, err)
	require.True(t, stop)
	require.False(t, runner.drwaOriginalCycleStarted.Load())
	require.Nil(t, runner.drwaContinuation)
	chain := filepath.Join(cfg.FlagsConfig.DbDir, common.DefaultDBPath, cfg.GeneralConfig.GeneralSettings.ChainID)
	entries, err := os.ReadDir(chain)
	require.NoError(t, err)
	require.NotEmpty(t, entries, "ordinary native state was persisted")
	require.NoDirExists(t, filepath.Join(chain, drwa.DeploymentIdentityRecord))
}

func x20EphemeralValidator(t *testing.T, root string) string {
	t.Helper()
	secret, public := signing.NewKeyGenerator(mcl.NewSuiteBLS12()).GeneratePair()
	secretBytes, err := secret.ToByteArray()
	require.NoError(t, err)
	publicBytes, err := public.ToByteArray()
	require.NoError(t, err)
	name := filepath.Join(root, "validator.pem")
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	require.NoError(t, err)
	saveErr := core.SaveSkToPemFile(file, hex.EncodeToString(publicBytes), []byte(hex.EncodeToString(secretBytes)))
	require.NoError(t, file.Close())
	require.NoError(t, saveErr)
	return name
}
