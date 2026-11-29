package node

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryMocks "github.com/multiversx/mx-chain-go/node/mock/factory"
)

// Owner decision entry 79, point 6: "Require version 2 for initial DRWA
// qualification". At the node runner, on the production loader with the
// shipped configuration files: a managed DRWA start whose enforcement epoch
// lies before the epoch at which the node's smart-contract processor proxy
// selects version 2 (SCProcessorV2EnableEpoch; the proxy selects version 2
// exactly while that flag is enabled in the confirmed epoch) is refused - on
// an original start and on the restart of a persisted startup alike - and the
// same start is admitted when version 2 is selected at the enforcement epoch
// or earlier. The node builds nothing in the refused case.
func TestQualSP238EnforcementNeedsProcessorVersionTwoAtStartupAndRestart(t *testing.T) {
	const enforcement = 3
	for _, persisted := range []bool{true, false} {
		for _, versionTwoFrom := range []uint32{0, enforcement - 1, enforcement, enforcement + 1, 1 << 30} {
			label := fmt.Sprintf("persisted %v, version 2 from epoch %d", persisted, versionTwoFrom)
			cfg := qualB15LoadedNodeConfigs(t)
			cfg.EpochConfig.EnableEpochs.SCProcessorV2EnableEpoch = versionTwoFrom
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			overlay := filepath.Join(dir, "drwa.toml")
			raw := []byte(fmt.Sprintf("DRWAEnforcementEnableEpoch = %d\n", enforcement))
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
			if versionTwoFrom > enforcement {
				require.EqualError(t, err, fmt.Sprintf("DRWA prerequisite SCProcessorV2Flag is inactive at epoch %d", enforcement), label)
				require.Nil(t, programmes, label)
				require.Nil(t, startup, label)
				require.Nil(t, candidate, label)
				continue
			}
			require.NoError(t, err, label)
			require.NotNil(t, candidate, label)
			require.NotNil(t, startup, label)
		}
	}
}

// A node that does not enforce DRWA is not asked: it builds no candidate and
// starts with the processor proxy selecting version 1 for as long as its own
// configuration says, as upstream.
func TestQualSP238ProcessorVersionOrdinaryNodeUnaffected(t *testing.T) {
	cfg := qualB15LoadedNodeConfigs(t)
	cfg.EpochConfig.EnableEpochs.SCProcessorV2EnableEpoch = 1 << 30
	components := &factoryMocks.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}, Hash: blake2b.NewBlake2b()}
	programmes, startup, candidate, err := loadManagedInitialProgrammeData(cfg, components)
	require.NoError(t, err)
	require.Nil(t, programmes)
	require.Nil(t, startup)
	require.Nil(t, candidate)
	require.NoError(t, ValidateDRWAStartupMode(cfg))
}
