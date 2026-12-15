//go:build linux

package node

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Restart admission must reject a changed backing role or executable while
// leaving the durable original-generation store untouched.
func TestX64Round46RestartStoreKeepsNativeRoleAndRelease(t *testing.T) {
	r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
	require.NoError(t, r.prepareDRWAComponentCycle())
	persist()
	cfg := r.configs
	view := r.drwaOriginalStartup.Clone()
	view.Persisted = true
	view.PredecessorConfiguration = view.SelectedConfiguration.Clone()
	cfg.DRWAInitialProgrammeStartup = view
	cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = nil
	require.NoError(t, validateDRWARestartStore(cfg))

	role := cfg.FlagsConfig.WorkingDir
	for name, mutate := range map[string]func(){
		"relative role": func() { cfg.FlagsConfig.WorkingDir = "relative" },
		"unclean role":  func() { cfg.FlagsConfig.WorkingDir = role + string(filepath.Separator) + "." },
		"split role":    func() { cfg.FlagsConfig.DbDir = filepath.Dir(role) },
	} {
		t.Run(name, func(t *testing.T) {
			mutate()
			require.ErrorIs(t, validateDRWARestartStore(cfg), drwa.ErrDeploymentIdentity)
			cfg.FlagsConfig.WorkingDir, cfg.FlagsConfig.DbDir = role, role
			require.NoError(t, validateDRWARestartStore(cfg))
		})
	}
	prior := cfg.DRWAInitialProgrammeStartup.ReleaseBinary
	cfg.DRWAInitialProgrammeStartup.ReleaseBinary.Digest[0] ^= 1
	require.Error(t, validateDRWARestartStore(cfg), "the running binary cannot satisfy a changed release pin")
	cfg.DRWAInitialProgrammeStartup.ReleaseBinary = prior
	require.NoError(t, validateDRWARestartStore(cfg))
	// A package without a selected release member still authenticates its
	// retained database; only the optional executable pin check is skipped.
	startup := cfg.DRWAInitialProgrammeStartup
	startup.ReleaseBinary = config.DRWAStartupReleaseBinary{}
	startup.SelectedConfiguration.ReleaseBinary = config.DRWAStartupReleaseBinary{}
	startup.PredecessorConfiguration.ReleaseBinary = config.DRWAStartupReleaseBinary{}
	require.NoError(t, validateDRWARestartStore(cfg))
}
