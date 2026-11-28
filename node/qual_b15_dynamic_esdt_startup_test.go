package node

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryMocks "github.com/multiversx/mx-chain-go/node/mock/factory"
	"github.com/stretchr/testify/require"
)

func qualB15LoadedNodeConfigs(t *testing.T) *config.Configs {
	t.Helper()
	configDir := filepath.Join("..", "cmd", "node", "config")
	cfg := &config.Configs{}
	var err error
	cfg.GeneralConfig, err = common.LoadMainConfig(filepath.Join(configDir, "config.toml"))
	require.NoError(t, err)
	cfg.EpochConfig, err = common.LoadEpochConfig(filepath.Join(configDir, "enableEpochs.toml"))
	require.NoError(t, err)
	cfg.RoundConfig, err = common.LoadRoundConfig(filepath.Join(configDir, "enableRounds.toml"))
	require.NoError(t, err)
	cfg.EconomicsConfig, err = common.LoadEconomicsConfig(filepath.Join(configDir, "economics.toml"))
	require.NoError(t, err)
	cfg.RatingsConfig, err = common.LoadRatingsConfig(filepath.Join(configDir, "ratings.toml"))
	require.NoError(t, err)
	return cfg
}

// OWNER_DECISIONS entry 51 (B15) at the node runner: the managed DRWA startup
// builds the configuration candidate for an original start and for the restart
// of a persisted startup alike, so both refuse an inverted dynamic-token order.
func TestQualB15DynamicESDTStartupAndRestart(t *testing.T) {
	for _, persisted := range []bool{true, false} {
		for _, inverted := range []bool{false, true} {
			cfg := qualB15LoadedNodeConfigs(t)
			if inverted {
				cfg.EpochConfig.EnableEpochs.DynamicESDTEnableEpoch, cfg.EpochConfig.EnableEpochs.ESDTEnableEpoch = 2, 1
			}
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			overlay := filepath.Join(dir, "drwa.toml")
			raw := []byte("DRWAEnforcementEnableEpoch = 3\n")
			require.NoError(t, os.WriteFile(overlay, raw, 0600))
			cfg.ConfigurationPathsHolder = &config.ConfigurationPathsHolder{DRWA: overlay}
			cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
			cfg.DRWAInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{
				Persisted: persisted,
				Limits:    *qualStageALimits(),
				Minimum: config.DRWAMinimumGenesis{
					ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2},
					MaxEverTokens: 1, RegistryProofBytes: 1,
				},
				OriginalDatabasePath: filepath.Join(dir, "unopened-store"),
				OverlaySHA256:        sha256.Sum256(raw),
				OverlayMaxBytes:      int64(len(raw)),
			}
			if !persisted {
				data := qualStageARaw(t)
				path := filepath.Join(dir, "programme")
				require.NoError(t, os.WriteFile(path, data, 0600))
				cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = []config.DRWAInitialProgrammeInput{{
					Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
				}}
			}
			components := &factoryMocks.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}, Hash: blake2b.NewBlake2b()}
			programmes, startup, candidate, err := loadManagedInitialProgrammeData(cfg, components)
			if inverted {
				require.EqualError(t, err, "DRWA requires DynamicESDTEnableEpoch (2) <= ESDTEnableEpoch (1)")
				require.Nil(t, programmes)
				require.Nil(t, startup)
				require.Nil(t, candidate)
				continue
			}
			require.NoError(t, err)
			require.NotNil(t, candidate)
			require.NotNil(t, startup)
			require.Equal(t, persisted, len(programmes) == 0)
		}
	}
}

// Differential: a node without DRWA builds no candidate and admits the inverted
// order as upstream does; the startup-mode gate is unaffected as well.
func TestQualB15DynamicESDTOrdinaryNodeUnaffected(t *testing.T) {
	cfg := qualB15LoadedNodeConfigs(t)
	cfg.EpochConfig.EnableEpochs.DynamicESDTEnableEpoch, cfg.EpochConfig.EnableEpochs.ESDTEnableEpoch = 2, 1
	components := &factoryMocks.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}, Hash: blake2b.NewBlake2b()}
	programmes, startup, candidate, err := loadManagedInitialProgrammeData(cfg, components)
	require.NoError(t, err)
	require.Nil(t, programmes)
	require.Nil(t, startup)
	require.Nil(t, candidate)
	require.NoError(t, ValidateDRWAStartupMode(cfg))
}
