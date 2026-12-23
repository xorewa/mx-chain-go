package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY05RestartPreflightRefusesInvalidPinBoundsBeforeDBOpen(t *testing.T) {
	f, _ := sp259CommittedGenesis(t)
	startup := f.drwaInitialProgrammeStartup
	path := startup.OriginalDatabasePath
	unitPath, err := drwaIdentityPath(path)
	require.NoError(t, err)
	current := filepath.Join(unitPath, "CURRENT")
	before, err := os.ReadFile(current)
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		edit func(*string, *int)
	}{
		{"short decoded digest", func(sha *string, _ *int) { *sha = (*sha)[:len(*sha)-2] }},
		{"zero byte bound", func(_ *string, bound *int) { *bound = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := *f.drwaDeploymentIdentity
			sha, bound := input.SHA256, input.MaxBytes
			tc.edit(&sha, &bound)
			input.SHA256, input.MaxBytes = sha, bound
			got := CheckDRWARestartIdentity(path, &input, startup, f.drwaInitialProgrammeCompanion, &f.config)
			require.ErrorIs(t, got, drwa.ErrDeploymentIdentity)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
			unchanged, readErr := os.ReadFile(current)
			require.NoError(t, readErr)
			require.Equal(t, before, unchanged)
		})
	}
	require.NoError(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config))
}
