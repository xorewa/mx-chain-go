package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Compare both startup preflight outcomes with the same unavailable ordinary
// filesystem dependency. No real startup, release, appointment, owner, network,
// or storage cleanup is performed: the scratch backing path is a regular file.
func TestQualR17StartupCleanupDifferential(t *testing.T) {
	dir := t.TempDir()
	blockedPath := filepath.Join(dir, "ordinary-unavailable-directory")
	original := []byte("ordinary fixture remains unchanged")
	require.NoError(t, os.WriteFile(blockedPath, original, 0600))
	// The pre-existing native cleanup function is the ordinary outcome oracle.
	ordinaryError := cleanupStorageIfNecessary(blockedPath, true)
	require.Error(t, ordinaryError)

	for _, withDRWA := range []bool{false, true} {
		configs := &config.Configs{
			GeneralConfig: &config.Config{},
			FlagsConfig: &config.ContextFlagsConfig{
				WorkingDir: dir, DbDir: blockedPath, CleanupStorage: true,
			},
			ConfigurationPathsHolder: &config.ConfigurationPathsHolder{
				Nodes: filepath.Join(dir, "ordinary-nodes.json"),
			},
			ImportDbConfig: &config.ImportDbConfig{},
		}
		if withDRWA {
			// Presence only, not an admitted startup record. The approved
			// preflight refuses the incompatible mode before any provider starts.
			configs.DRWAInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{}
			require.ErrorIs(t, ValidateDRWAStartupMode(configs), drwa.ErrDeploymentIdentity)
		} else {
			require.NoError(t, ValidateDRWAStartupMode(configs))
		}
		err := (&nodeRunner{configs: configs}).Start()
		if withDRWA {
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		} else {
			require.EqualError(t, err, ordinaryError.Error())
		}
		got, readErr := os.ReadFile(blockedPath)
		require.NoError(t, readErr)
		require.Equal(t, original, got)
	}
}
