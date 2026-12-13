//go:build linux && amd64

package processing

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func x50AssertOutputLockReleased(t *testing.T, root *drwaOriginalOutputRoot) {
	t.Helper()
	parent, err := unix.Openat(root.identity.fd, ".", drwaOutputDirectoryFlags, 0)
	require.NoError(t, err)
	require.NoError(t, unix.Flock(parent, unix.LOCK_EX|unix.LOCK_NB))
	require.NoError(t, unix.Flock(parent, unix.LOCK_UN))
	require.NoError(t, unix.Close(parent))
}

func x50AssertDescriptorClosed(t *testing.T, fd int) {
	t.Helper()
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	require.ErrorIs(t, err, unix.EBADF)
}

func x50VerifySyntheticOutput(f *syntheticDRWAProvenanceFixture, raw []byte) func(drwaProvenanceCaptureOpener) error {
	return func(opener drwaProvenanceCaptureOpener) error {
		_, err := f.unit.verifyOriginalGenerationLocked(opener, f.expected, raw, f.m, f.h)
		return err
	}
}

func TestX50OriginalOutputPublishFaultsFailClosedAndReleaseResources(t *testing.T) {
	t.Run("parent directory open", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "chain")
		f := openSyntheticOriginalOutput(t, path, 1, true)
		raw := f.db.values[drwaOriginalGenerationProvenanceKey]
		t.Run("injected refusal", func(t *testing.T) {
			identityFD := uint32(f.unit.originalOutput.identity.fd)
			filterX20KernelCall(t, unix.SYS_OPENAT, &identityFD, unix.EACCES)
			err := f.unit.originalOutput.publish(raw, x50VerifySyntheticOutput(f, raw), nil)
			require.ErrorIs(t, err, unix.EACCES)
		})
		requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
		x50AssertOutputLockReleased(t, f.unit.originalOutput)
	})

	t.Run("existing-name stat", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "chain")
		f := openSyntheticOriginalOutput(t, path, 1, true)
		raw := f.db.values[drwaOriginalGenerationProvenanceKey]
		t.Run("injected refusal", func(t *testing.T) {
			filterX20KernelCall(t, unix.SYS_NEWFSTATAT, nil, unix.EIO)
			err := f.unit.originalOutput.publish(raw, x50VerifySyntheticOutput(f, raw), nil)
			require.ErrorIs(t, err, unix.EIO)
		})
		requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
		x50AssertOutputLockReleased(t, f.unit.originalOutput)
	})

	t.Run("anonymous stage open", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "chain")
		f := openSyntheticOriginalOutput(t, path, 1, true)
		raw := f.db.values[drwaOriginalGenerationProvenanceKey]
		t.Run("injected refusal", func(t *testing.T) {
			stageFlags := uint32(unix.O_TMPFILE | unix.O_RDWR | unix.O_CLOEXEC)
			filterOriginalCaptureKernelCall(t, unix.SYS_OPENAT, 2, &stageFlags, true, unix.ENOSPC)
			err := f.unit.originalOutput.publish(raw, x50VerifySyntheticOutput(f, raw), nil)
			require.ErrorIs(t, err, unix.ENOSPC)
		})
		requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
		x50AssertOutputLockReleased(t, f.unit.originalOutput)
	})

	t.Run("staged descriptor changes before placement", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "chain")
		f := openSyntheticOriginalOutput(t, path, 1, true)
		raw := f.db.values[drwaOriginalGenerationProvenanceKey]
		stageFD := -1
		var stageFile *os.File
		err := f.unit.originalOutput.publish(raw, func(opener drwaProvenanceCaptureOpener) error {
			stage := opener.(drwaStagedOriginalOutput)
			stageFile, stageFD = stage.file, int(stage.file.Fd())
			return x50VerifySyntheticOutput(f, raw)(opener)
		}, func(step string) error {
			if step == "before placement" {
				require.NoError(t, stageFile.Chmod(0600))
			}
			return nil
		})
		require.ErrorIs(t, err, errDRWAProvenanceTorn)
		requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
		x50AssertDescriptorClosed(t, stageFD)
		x50AssertOutputLockReleased(t, f.unit.originalOutput)
	})

	t.Run("late identity verification", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "chain")
		f := openSyntheticOriginalOutput(t, path, 1, true)
		raw := f.db.values[drwaOriginalGenerationProvenanceKey]
		lateErr := errors.New("late identity verification refused")
		verifications, stageFD := 0, -1
		err := f.unit.originalOutput.publish(raw, func(opener drwaProvenanceCaptureOpener) error {
			verifications++
			if stage, ok := opener.(drwaStagedOriginalOutput); ok {
				stageFD = int(stage.file.Fd())
			}
			if err := x50VerifySyntheticOutput(f, raw)(opener); err != nil {
				return err
			}
			if verifications == 2 {
				return lateErr
			}
			return nil
		}, nil)
		require.ErrorIs(t, err, lateErr)
		require.Equal(t, 2, verifications)
		assertSyntheticOriginalOutput(t, f)
		x50AssertDescriptorClosed(t, stageFD)
		x50AssertOutputLockReleased(t, f.unit.originalOutput)
	})
}
