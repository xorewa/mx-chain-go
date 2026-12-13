//go:build linux

package processing

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const drwaOutputStagePrefix = ".drwa-original-output-"

func TestDRWAOriginalOutputRestartRefusesWhileIdentityDirectoryIsLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	fixture := openSyntheticOriginalOutput(t, path, 1, true)
	parent := filepath.Dir(syntheticOriginalOutputPath(t, path))
	stage := filepath.Join(parent, drwaOutputStagePrefix+rand.Text())
	require.NoError(t, os.Mkdir(stage, 0700))
	require.NoError(t, fixture.unit.Close())
	writer, err := os.Open(parent)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	require.NoError(t, unix.Flock(int(writer.Fd()), unix.LOCK_EX|unix.LOCK_NB))

	restart := func() error {
		return cleanInterruptedDRWAOutput(path, fixture.identity.Raw(), fixture.db.values[drwaStartupCommitmentKey])
	}
	require.ErrorIs(t, restart(), unix.EWOULDBLOCK)
	require.DirExists(t, stage)
	require.NoError(t, unix.Flock(int(writer.Fd()), unix.LOCK_UN))
	require.NoError(t, restart())
	require.DirExists(t, stage)
}

func TestDRWAOriginalOutputRestartPreservesLegacyStageInodesAndContents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	fixture := openSyntheticOriginalOutput(t, path, 1, true)
	final := syntheticOriginalOutputPath(t, path)
	stage := filepath.Join(filepath.Dir(final), drwaOutputStagePrefix+rand.Text())
	empty := filepath.Join(filepath.Dir(final), drwaOutputStagePrefix+rand.Text())
	require.NoError(t, os.Mkdir(stage, 0700))
	require.NoError(t, os.Mkdir(empty, 0700))
	member := filepath.Join(stage, drwa.DeploymentIdentityRecord)
	original := fixture.identity.Raw()
	require.NoError(t, os.WriteFile(member, original, 0600))
	for _, entry := range []string{stage, empty, member} {
		before, err := os.Lstat(entry)
		require.NoError(t, err)
		t.Cleanup(func() {
			after, err := os.Lstat(entry)
			if assert.NoError(t, err, "restart must leave legacy entries in place") {
				assert.True(t, os.SameFile(before, after))
			}
		})
	}
	require.NoError(t, fixture.unit.Close())
	require.NoError(t, cleanInterruptedDRWAOutput(path, original, fixture.db.values[drwaStartupCommitmentKey]))
	actual, err := os.ReadFile(member)
	require.NoError(t, err, "restart must leave legacy contents in place")
	require.Equal(t, original, actual)
}
