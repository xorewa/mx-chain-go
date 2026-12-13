//go:build linux && amd64

package processing

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDRWAOriginalOutputFallbackFaultsPreserveEmptyFinalName(t *testing.T) {
	directoryFlags := uint32(drwaOutputDirectoryFlags)
	for _, fault := range []struct {
		name     string
		call     uint32
		argument uint32
		match    *uint32
	}{
		{"open proc descriptor directory", unix.SYS_OPENAT, 2, &directoryFlags},
		{"stat proc filesystem", unix.SYS_FSTATFS, 0, nil},
		{"stat proc descriptor alias", unix.SYS_NEWFSTATAT, 0, nil},
	} {
		t.Run(fault.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			raw := f.db.values[drwaOriginalGenerationProvenanceKey]
			t.Run("injected kernel fault", func(t *testing.T) {
				err := f.unit.originalOutput.publish(raw, func(opener drwaProvenanceCaptureOpener) error {
					if staged, ok := opener.(drwaStagedOriginalOutput); ok {
						fd := uint32(staged.file.Fd())
						filterX20KernelCall(t, unix.SYS_LINKAT, &fd, unix.EPERM)
					}
					_, err := f.unit.verifyOriginalGenerationLocked(opener, f.expected, raw, f.m, f.h)
					return err
				}, func(step string) error {
					if step == "before placement" {
						filterOriginalCaptureKernelCall(t, fault.call, fault.argument, fault.match, true, unix.EIO)
					}
					return nil
				})
				require.ErrorIs(t, err, unix.EIO)
			})
			requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
		})
	}
}

func TestDRWAOriginalOutputFallbackRejectsChangedAnonymousFile(t *testing.T) {
	dir := t.TempDir()
	parent, err := unix.Open(dir, drwaOutputDirectoryFlags, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(parent)) })
	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0400)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
	var verified unix.Stat_t
	require.NoError(t, unix.Fstat(fd, &verified))
	require.EqualValues(t, 0, verified.Nlink)
	require.NoError(t, unix.Fchmod(fd, 0600))

	t.Run("empty path unavailable", func(t *testing.T) {
		source := uint32(fd)
		filterX20KernelCall(t, unix.SYS_LINKAT, &source, unix.EPERM)
		require.ErrorIs(t, linkDRWAOriginalOutput(fd, parent, drwaOriginalGenerationProvenanceKey, verified), errDRWAProvenanceTorn)
	})
	requireNoSyntheticOutput(t, filepath.Join(dir, drwaOriginalGenerationProvenanceKey))
}

func TestDRWAOriginalOutputPhaseSpecificDescriptorStatRefusals(t *testing.T) {
	for _, phase := range []string{"open anonymous stage", "before placement", "set linked"} {
		t.Run(phase, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			raw := f.db.values[drwaOriginalGenerationProvenanceKey]
			t.Run("injected descriptor fault", func(t *testing.T) {
				var fd uint32
				err := f.unit.originalOutput.publish(raw, func(opener drwaProvenanceCaptureOpener) error {
					if staged, ok := opener.(drwaStagedOriginalOutput); ok {
						fd = uint32(staged.file.Fd())
						if phase == "open anonymous stage" {
							filterX20KernelCall(t, unix.SYS_FSTAT, &fd, unix.EIO)
						}
					}
					_, err := f.unit.verifyOriginalGenerationLocked(opener, f.expected, raw, f.m, f.h)
					return err
				}, func(step string) error {
					if step == phase {
						filterX20KernelCall(t, unix.SYS_FSTAT, &fd, unix.EIO)
					}
					return nil
				})
				require.ErrorIs(t, err, unix.EIO)
			})
			if phase == "set linked" {
				assertSyntheticOriginalOutput(t, f)
			} else {
				requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
			}
		})
	}
}

func TestDRWAOriginalGenerationCheckedCaptureReopenRefusals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := openSyntheticOriginalOutput(t, path, 1, true)
	require.NoError(t, publishSyntheticOriginalOutput(f, nil))
	name := syntheticOriginalOutputPath(t, path)
	source, err := unix.Open(name, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(source)) })
	var expected unix.Stat_t
	require.NoError(t, unix.Fstat(source, &expected))

	t.Run("cannot reopen for reading", func(t *testing.T) {
		filterX20KernelCall(t, unix.SYS_OPENAT, nil, unix.EACCES)
		capture, err := openDRWAProvenanceDescriptor(source, expected)
		require.Nil(t, capture)
		require.ErrorIs(t, err, errDRWAProvenanceReadFailed)
		require.ErrorIs(t, err, unix.EACCES)
	})
	t.Run("cannot stat the reopened descriptor", func(t *testing.T) {
		allowedSource := uint32(source)
		filterOriginalCaptureKernelCall(t, unix.SYS_FSTAT, 0, &allowedSource, false, unix.EIO)
		capture, err := openDRWAProvenanceDescriptor(source, expected)
		require.Nil(t, capture)
		require.ErrorIs(t, err, unix.EIO)
	})
	assertSyntheticOriginalOutput(t, f)
}
