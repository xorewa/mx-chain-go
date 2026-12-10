package node

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	factoryMocks "github.com/multiversx/mx-chain-go/node/mock/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func r17StartupConfigBytes(t *testing.T, cfg *config.Configs) []byte {
	t.Helper()
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	return raw
}

// These two fields are deliberately excluded from config.Configs' JSON
// representation. Capture their values independently of the loader and its
// production Clone methods, including independent backing arrays.
type r17StartupExcludedFields struct {
	identity *config.DRWADeploymentIdentityConfig
	startup  *config.DRWAInitialProgrammeStartup
}

func r17StartupCaptureExcludedFields(cfg *config.Configs) r17StartupExcludedFields {
	var before r17StartupExcludedFields
	if identity := cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity; identity != nil {
		copy := *identity
		before.identity = &copy
	}
	if startup := cfg.DRWAInitialProgrammeStartup; startup != nil {
		copy := *startup
		copy.Limits.AdmissionRole = slices.Clone(startup.Limits.AdmissionRole)
		copy.Limits.IndependentRole = slices.Clone(startup.Limits.IndependentRole)
		copy.Minimum.ActionClasses = slices.Clone(startup.Minimum.ActionClasses)
		copyConfiguration := func(selected *config.DRWAStartupConfiguration) *config.DRWAStartupConfiguration {
			if selected == nil {
				return nil
			}
			copied := *selected
			copied.Exclusions = slices.Clone(selected.Exclusions)
			return &copied
		}
		copy.SelectedConfiguration = copyConfiguration(startup.SelectedConfiguration)
		copy.PredecessorConfiguration = copyConfiguration(startup.PredecessorConfiguration)
		before.startup = &copy
	}
	return before
}

func (before r17StartupExcludedFields) requireUnchanged(t *testing.T, cfg *config.Configs) {
	t.Helper()
	require.Equal(t, before.identity, cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity)
	require.Equal(t, before.startup, cfg.DRWAInitialProgrammeStartup)
}

// FUNCTIONAL only: read the actual managed startup configuration in both
// original and persisted modes, using the retained synthetic loader inputs.
// No node or storage service is started, no admission or runtime credit.
func TestQualR17CStartupManagedConfigurationReadback(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	overlay := filepath.Join(dir, "drwa.toml")
	overlayBytes := []byte("DRWAEnforcementEnableEpoch = 3\n")
	overlayPin := sha256.Sum256(overlayBytes)
	require.NoError(t, os.WriteFile(overlay, overlayBytes, 0600))
	programmePath := filepath.Join(dir, "programme")
	programmeBytes := qualStageARaw(t)
	require.NoError(t, os.WriteFile(programmePath, programmeBytes, 0600))
	databasePath := filepath.Join(dir, "unopened-store")
	components := &factoryMocks.CoreComponentsMock{
		IntMarsh: &marshal.GogoProtoMarshalizer{},
		Hash:     blake2b.NewBlake2b(),
	}

	var expectedEpochs map[string]uint32
	var expectedRounds map[string]uint64
	for _, persisted := range []bool{false, true} {
		t.Run(fmt.Sprintf("persisted=%t", persisted), func(t *testing.T) {
			cfg := qualB15LoadedNodeConfigs(t)
			cfg.ConfigurationPathsHolder = &config.ConfigurationPathsHolder{DRWA: overlay}
			cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{}
			cfg.DRWAInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{
				Persisted: persisted,
				Limits:    *qualStageALimits(),
				Minimum: config.DRWAMinimumGenesis{
					ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2},
					MaxEverTokens: 1, RegistryProofBytes: 1,
				},
				OriginalDatabasePath: databasePath,
				OverlaySHA256:        overlayPin,
				OverlayMaxBytes:      int64(len(overlayBytes)),
			}
			if !persisted {
				cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = []config.DRWAInitialProgrammeInput{{
					Path: programmePath, SHA256: fmt.Sprintf("%x", sha256.Sum256(programmeBytes)),
				}}
			}
			before := r17StartupConfigBytes(t, cfg)
			for i := 0; i < 2; i++ {
				excludedBefore := r17StartupCaptureExcludedFields(cfg)
				programmes, startup, candidate, loadErr := loadManagedInitialProgrammeData(cfg, components)
				excludedBefore.requireUnchanged(t, cfg)
				require.NoError(t, loadErr)
				require.NotNil(t, startup)
				require.Equal(t, excludedBefore.startup, startup)
				require.NotSame(t, cfg.DRWAInitialProgrammeStartup, startup)
				require.Equal(t, cfg.DRWAInitialProgrammeStartup, startup)
				require.NotNil(t, candidate)
				require.True(t, candidate.MatchesPinnedOverlay(overlay, overlayPin))
				require.Equal(t, uint32(3), candidate.EnforcementEpoch())
				if persisted {
					require.Empty(t, programmes)
				} else {
					require.Len(t, programmes, 1)
					require.Equal(t, programmeBytes, programmes[0].Raw())
				}
				e, r := candidate.ActivationInventory()
				require.NotEmpty(t, e)
				require.NotEmpty(t, r)
				if expectedEpochs == nil {
					expectedEpochs, expectedRounds = e, r
				}
				require.Equal(t, expectedEpochs, e)
				require.Equal(t, expectedRounds, r)
				r17CStartupNativeScheduleReadback(t, cfg, candidate)
				require.Equal(t, before, r17StartupConfigBytes(t, cfg))
				require.NoFileExists(t, databasePath)
				require.NoDirExists(t, databasePath)
			}
			// Missing setup input is a normal incomplete configuration, not a
			// qualifying startup. Refuse before any database can be opened.
			if !persisted {
				cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = nil
				incomplete := r17StartupConfigBytes(t, cfg)
				excludedBefore := r17StartupCaptureExcludedFields(cfg)
				programmes, startup, candidate, loadErr := loadManagedInitialProgrammeData(cfg, components)
				excludedBefore.requireUnchanged(t, cfg)
				require.ErrorIs(t, loadErr, drwa.ErrInitialProgrammeLimits)
				require.Nil(t, programmes)
				require.Nil(t, startup)
				require.Nil(t, candidate)
				require.Equal(t, incomplete, r17StartupConfigBytes(t, cfg))
				require.NoFileExists(t, databasePath)
				require.NoDirExists(t, databasePath)
			}
		})
	}
	for path, want := range map[string][]byte{overlay: overlayBytes, programmePath: programmeBytes} {
		got, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		require.Equal(t, want, got)
	}
}

func TestQualR17CStartupOrdinaryLoadedConfigurationUnchanged(t *testing.T) {
	cfg := qualB15LoadedNodeConfigs(t)
	// The unchanged native configuration loader is the control. An ordinary
	// preflight must leave every loaded object intact and create no DRWA owner.
	before := r17StartupConfigBytes(t, cfg)
	require.Equal(t, before, r17StartupConfigBytes(t, qualB15LoadedNodeConfigs(t)))
	for i := 0; i < 2; i++ {
		excludedBefore := r17StartupCaptureExcludedFields(cfg)
		require.Nil(t, excludedBefore.identity)
		require.Nil(t, excludedBefore.startup)
		programmes, startup, candidate, err := loadManagedInitialProgrammeData(cfg, nil)
		excludedBefore.requireUnchanged(t, cfg)
		require.NoError(t, err)
		require.Nil(t, programmes)
		require.Nil(t, startup)
		require.Nil(t, candidate)
		beforeValidation := r17StartupCaptureExcludedFields(cfg)
		require.NoError(t, ValidateDRWAStartupMode(cfg))
		beforeValidation.requireUnchanged(t, cfg)
		require.Equal(t, before, r17StartupConfigBytes(t, cfg))
	}
}
