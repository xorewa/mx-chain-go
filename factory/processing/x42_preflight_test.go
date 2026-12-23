package processing

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestX42PersistedProvenancePreflightPin(t *testing.T) {
	f, _ := sp259CommittedGenesis(t)
	startup := f.drwaInitialProgrammeStartup
	record := []byte("synthetic V1 transport bytes")
	f.drwaInitialProgrammeCompanion.PersistedProvenancePin = sha256.Sum256(record)
	path := startup.OriginalDatabasePath
	identityPath, err := drwaIdentityPath(path)
	require.NoError(t, err)
	capture := filepath.Join(identityPath, drwaOriginalGenerationProvenanceKey)
	require.NoError(t, os.Remove(capture))
	require.ErrorIs(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config), drwa.ErrDeploymentIdentity)
	require.NoError(t, os.WriteFile(capture, record, 0400))
	require.NoError(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config))
	f.drwaInitialProgrammeCompanion.PersistedProvenancePin = sha256.Sum256([]byte("different capture"))
	require.ErrorIs(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config), drwa.ErrDeploymentIdentity)
	f.drwaInitialProgrammeCompanion.PersistedProvenancePin = sha256.Sum256(record)
	require.NoError(t, os.Remove(capture))
	require.NoError(t, os.WriteFile(capture, nil, 0400))
	require.ErrorIs(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config), drwa.ErrDeploymentIdentity)
	require.NoError(t, os.Remove(capture))
	target := filepath.Join(t.TempDir(), "foreign")
	require.NoError(t, os.WriteFile(target, record, 0400))
	require.NoError(t, os.Symlink(target, capture))
	require.ErrorIs(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config), drwa.ErrDeploymentIdentity)
}

func TestX42PersistedPreflightRejectsZeroPin(t *testing.T) {
	f, _ := sp259CommittedGenesis(t)
	startup := f.drwaInitialProgrammeStartup
	f.drwaInitialProgrammeCompanion.PersistedProvenancePin = [32]byte{}
	require.Equal(t, [32]byte{}, f.drwaInitialProgrammeCompanion.PersistedProvenancePin)
	require.ErrorIs(t,
		CheckDRWARestartIdentity(startup.OriginalDatabasePath, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config),
		errDRWAProvenanceMissing)
}

func TestDRWAPersistedPreflightRejectsUnboundOriginalRole(t *testing.T) {
	f, _ := sp259CommittedGenesis(t)
	f.drwaInitialProgrammeCompanion.OriginalRoleBound = false
	require.ErrorIs(t, CheckDRWARestartIdentity(f.drwaInitialProgrammeStartup.OriginalDatabasePath,
		f.drwaDeploymentIdentity, f.drwaInitialProgrammeStartup, f.drwaInitialProgrammeCompanion, &f.config),
		errDRWAProvenanceMissing)
}

func TestX42ExistingIdentityDirectoryDoesNotCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent")
	_, directory, err := openDRWAExistingIdentityDirectory(path)
	require.Error(t, err)
	require.Nil(t, directory)
	_, err = os.Lstat(path)
	require.True(t, os.IsNotExist(err))
}

func TestX42PersistedPreflightRejectsMissingIdentityInputs(t *testing.T) {
	f, _ := sp259CommittedGenesis(t)
	startup := f.drwaInitialProgrammeStartup
	path := startup.OriginalDatabasePath
	input := *f.drwaDeploymentIdentity
	input.Path = filepath.Join(t.TempDir(), "absent-identity")
	require.Error(t, CheckDRWARestartIdentity(path, &input, startup, f.drwaInitialProgrammeCompanion, &f.config))
	identityPath, err := drwaIdentityPath(path)
	require.NoError(t, err)
	require.NoError(t, os.Rename(identityPath, identityPath+"-detached"))
	missingUnitErr := CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config)
	require.ErrorIs(t, missingUnitErr, drwa.ErrDeploymentIdentity)
	require.ErrorIs(t, missingUnitErr, os.ErrNotExist, "restart preflight must retain the missing unit's OS cause")
	require.NoError(t, os.Rename(identityPath+"-detached", identityPath))
	require.NoError(t, os.Remove(filepath.Join(identityPath, "CURRENT")))
	require.Error(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, startup, f.drwaInitialProgrammeCompanion, &f.config))
}
