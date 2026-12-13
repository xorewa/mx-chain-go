//go:build linux && amd64

package processing

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDRWAOriginalOutputRestartPreservesUnrecognizedStages(t *testing.T) {
	path := t.TempDir()
	valid := drwaOutputStagePrefix + rand.Text()
	wrongMode := drwaOutputStagePrefix + rand.Text()
	linkedMember := drwaOutputStagePrefix + rand.Text()
	directLink := drwaOutputStagePrefix + rand.Text()
	regularFile := drwaOutputStagePrefix + rand.Text()
	for _, stage := range []string{valid, wrongMode, linkedMember} {
		require.NoError(t, os.Mkdir(filepath.Join(path, stage), 0700))
	}
	require.NoError(t, os.Chmod(filepath.Join(path, wrongMode), 0750))
	require.NoError(t, os.Symlink(filepath.Join(path, wrongMode), filepath.Join(path, directLink)))
	original := filepath.Join(path, regularFile)
	require.NoError(t, os.WriteFile(original, []byte("independent data"), 0600))
	require.NoError(t, os.Link(original, filepath.Join(path, linkedMember, drwaStartupCommitmentKey)))
	require.NoError(t, os.WriteFile(filepath.Join(path, valid, drwaStartupCommitmentKey), []byte("interrupted"), 0600))
	_, directory, err := openDRWAIdentityPath(path, false)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, directory.close()) })

	require.NoError(t, checkDRWAOutputDirectoryLock(directory))
	require.DirExists(t, filepath.Join(path, valid))
	for _, stage := range []string{wrongMode, linkedMember, directLink, regularFile} {
		_, err = os.Lstat(filepath.Join(path, stage))
		require.NoError(t, err)
	}
	bytes, err := os.ReadFile(original)
	require.NoError(t, err)
	require.Equal(t, []byte("independent data"), bytes)
}

func TestDRWAOriginalOutputInterruptedCleanupRequiresExistingLock(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "chain")
	unit, err := drwaIdentityPath(path)
	require.NoError(t, err)
	commitment := []byte("synthetic commitment")
	identity := []byte("synthetic identity")
	require.ErrorIs(t, cleanInterruptedDRWAOutput(path, identity, nil), drwa.ErrDeploymentIdentity)
	require.ErrorIs(t, cleanInterruptedDRWAOutput("relative", identity, commitment), drwa.ErrDeploymentIdentity)
	require.ErrorIs(t, cleanInterruptedDRWAOutput(path, identity, commitment), unix.ENOENT)
	require.NoError(t, os.MkdirAll(unit, 0700))
	stage := filepath.Join(unit, drwaOutputStagePrefix+rand.Text())
	require.NoError(t, os.Mkdir(stage, 0700))
	require.ErrorIs(t, cleanInterruptedDRWAOutput(path, identity, commitment), unix.ENOENT)
	lock := filepath.Join(unit, "LOCK")
	foreign := filepath.Join(root, "foreign")
	require.NoError(t, os.WriteFile(foreign, []byte("independent"), 0600))
	require.NoError(t, os.Symlink(foreign, lock))
	require.ErrorIs(t, cleanInterruptedDRWAOutput(path, identity, commitment), drwa.ErrDeploymentIdentity)
	require.NoError(t, os.Remove(lock))
	require.NoError(t, os.WriteFile(lock, nil, 0600))
	require.Error(t, cleanInterruptedDRWAOutput(path, identity, commitment))
	require.DirExists(t, stage)
	require.NoFileExists(t, filepath.Join(unit, "CURRENT"))
}

func TestDRWAOriginalOutputPersistedIdentityClosesOnDirectoryLockFailure(t *testing.T) {
	f, identity := sp259CommittedGenesis(t)
	path := f.drwaInitialProgrammeStartup.OriginalDatabasePath
	unit, err := drwaIdentityPath(path)
	require.NoError(t, err)
	stage := filepath.Join(unit, drwaOutputStagePrefix+rand.Text())
	require.NoError(t, os.Mkdir(stage, 0700))
	// A fresh lifecycle owns this restart, as it does after process exit.
	f.drwaIdentityOwner = drwaIdentityLifecycle{}
	writer, err := os.Open(unit)
	require.NoError(t, err)
	defer func() { require.NoError(t, writer.Close()) }()
	require.NoError(t, unix.Flock(int(writer.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	opened, err := f.openConfiguredDRWAIdentity()
	require.ErrorIs(t, err, unix.EWOULDBLOCK)
	require.Nil(t, opened)
	require.Nil(t, f.drwaIdentityOwner.unit)
	require.NoError(t, unix.Flock(int(writer.Fd()), unix.LOCK_UN))
	require.DirExists(t, stage)
	f.drwaIdentityOwner = drwaIdentityLifecycle{}
	opened, err = f.openConfiguredDRWAIdentity()
	require.NoError(t, err, "the failed owner must have released the native lock")
	t.Cleanup(func() { require.NoError(t, opened.Close()) })
	require.Equal(t, identity.Domain(), opened.Domain())
	require.DirExists(t, stage)
	f.drwaIdentityOwner = drwaIdentityLifecycle{}
	blocked, err := f.openConfiguredDRWAIdentity()
	require.Error(t, err)
	require.Nil(t, blocked)
	require.Nil(t, f.drwaIdentityOwner.unit)
}
