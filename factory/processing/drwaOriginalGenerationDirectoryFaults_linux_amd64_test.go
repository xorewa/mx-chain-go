//go:build linux && amd64

package processing

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDRWAOriginalOutputDirectoryAdmissionReturnsKernelFailures(t *testing.T) {
	root := t.TempDir()
	parent, err := unix.Open(root, drwaDirectoryFlags, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(parent)) })
	for _, tc := range []struct {
		name    string
		call    uint32
		present bool
	}{{"mkdir", unix.SYS_MKDIRAT, false}, {"open child", unix.SYS_OPENAT, true}} {
		t.Run(tc.name, func(t *testing.T) {
			component := rand.Text()
			t.Run("reject", func(t *testing.T) {
				fd := uint32(parent)
				filterX20KernelCall(t, tc.call, &fd, unix.EACCES)
				child, err := createDRWAIdentityDirectory(parent, component)
				require.ErrorIs(t, err, unix.EACCES)
				require.Equal(t, -1, child)
			})
			if tc.present {
				require.DirExists(t, filepath.Join(root, component))
			} else {
				require.NoDirExists(t, filepath.Join(root, component))
			}
		})
	}
	t.Run("readable parent descriptor", func(t *testing.T) {
		fd := uint32(parent)
		filterX20KernelCall(t, unix.SYS_OPENAT, &fd, unix.EACCES)
		require.ErrorIs(t, syncDRWADirectory(parent), unix.EACCES)
	})
	for _, call := range []uint32{unix.SYS_OPENAT, unix.SYS_FSTAT, unix.SYS_NEWFSTATAT} {
		t.Run(fmt.Sprintf("descriptor binding syscall %d", call), func(t *testing.T) {
			filterX20KernelCall(t, call, nil, unix.EIO)
			alias, directory, err := openDRWAIdentityPath(root, false)
			require.ErrorIs(t, err, unix.EIO)
			require.Nil(t, directory)
			require.Empty(t, alias)
		})
	}
}

func TestDRWAOriginalOutputRestartPropagatesIdentityDirectoryFault(t *testing.T) {
	root := t.TempDir()
	_, directory, err := openDRWAIdentityPath(root, false)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, directory.close()) })
	t.Run("open directory to acquire lock", func(t *testing.T) {
		filterX20KernelCall(t, unix.SYS_OPENAT, nil, unix.EACCES)
		require.ErrorIs(t, checkDRWAOutputDirectoryLock(directory), unix.EACCES)
	})
}

func TestDRWAOriginalOutputVerifierRejectsChangedCaptureAfterReads(t *testing.T) {
	for _, mode := range []string{"renamed capture", "modified capture", "descriptor stat error", "named stat error"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			require.NoError(t, publishSyntheticOriginalOutput(f, nil))
			final := syntheticOriginalOutputPath(t, path)
			capture, err := f.unit.provenance.openCapture()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, capture.close()) })
			for _, name := range []string{drwaOriginalGenerationProvenanceKey, drwa.DeploymentIdentityRecord, drwaStartupCommitmentKey} {
				_, err = capture.readBounded(name, drwaOriginalGenerationMaxBytes())
				require.NoError(t, err)
			}
			switch mode {
			case "renamed capture":
				require.NoError(t, os.Rename(final, final+".moved"))
				require.ErrorIs(t, capture.verifyBinding(), errDRWAProvenanceTorn)
			case "modified capture":
				require.NoError(t, os.Chmod(final, 0600))
				require.NoError(t, os.WriteFile(final, []byte("different bytes"), 0600))
				require.ErrorIs(t, capture.verifyBinding(), errDRWAProvenanceTorn)
			case "descriptor stat error":
				t.Run("stat refused", func(t *testing.T) {
					filterX20KernelCall(t, unix.SYS_FSTAT, nil, unix.EIO)
					require.ErrorIs(t, capture.verifyBinding(), unix.EIO)
				})
			default:
				t.Run("named stat refused", func(t *testing.T) {
					filterX20KernelCall(t, unix.SYS_NEWFSTATAT, nil, unix.EACCES)
					require.ErrorIs(t, capture.verifyBinding(), unix.EACCES)
				})
			}
		})
	}
}

func TestDRWAOriginalOutputPublisherReportsPlacementFaults(t *testing.T) {
	for _, tc := range []struct {
		name    string
		step    string
		syscall uint32
		final   bool
	}{
		{"link", "before placement", unix.SYS_LINKAT, false},
		{"directory sync", "set linked", unix.SYS_FSYNC, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			final := syntheticOriginalOutputPath(t, path)
			t.Run("kernel failure", func(t *testing.T) {
				err := publishSyntheticOriginalOutput(f, func(step string) error {
					if step == tc.step {
						filterX20KernelCall(t, tc.syscall, nil, unix.EIO)
					}
					return nil
				})
				require.ErrorIs(t, err, unix.EIO)
			})
			require.NoError(t, f.unit.Close())
			reopened := openSyntheticOriginalOutput(t, path, 1, false)
			if tc.final {
				assertSyntheticOriginalOutput(t, reopened)
			} else {
				requireNoSyntheticOutput(t, final)
				_, err := reopened.unit.readOriginalGenerationProvenance(reopened.expected, reopened.m, reopened.h)
				require.ErrorIs(t, err, errDRWAProvenanceMissing)
			}
		})
	}
}

func TestDRWAOriginalOutputDescriptorLinkFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := openSyntheticOriginalOutput(t, path, 1, true)
	t.Run("empty path requires a capability", func(t *testing.T) {
		raw := f.db.values[drwaOriginalGenerationProvenanceKey]
		var source uint32
		verifiedStage := false
		err := f.unit.originalOutput.publish(raw, func(opener drwaProvenanceCaptureOpener) error {
			if stage, ok := opener.(drwaStagedOriginalOutput); ok {
				source = uint32(stage.file.Fd())
				verifiedStage = true
			}
			_, err := f.unit.verifyOriginalGenerationLocked(opener, f.expected, raw, f.m, f.h)
			return err
		}, func(step string) error {
			if step == "before placement" {
				require.True(t, verifiedStage)
				// The procfs fallback uses a different olddirfd.
				filterX20KernelCall(t, unix.SYS_LINKAT, &source, unix.EPERM)
			}
			return nil
		})
		require.NoError(t, err)
	})
	assertSyntheticOriginalOutput(t, f)
}

func TestDRWAOriginalOutputPublisherRefusesUnverifiableStage(t *testing.T) {
	for _, fault := range []struct {
		name    string
		syscall uint32
	}{
		{"stat anonymous stage", unix.SYS_FSTAT},
		{"read anonymous stage", unix.SYS_PREAD64},
	} {
		t.Run(fault.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			t.Run("kernel refusal", func(t *testing.T) {
				err := publishSyntheticOriginalOutput(f, func(step string) error {
					if step == "stage synced" {
						filterX20KernelCall(t, fault.syscall, nil, unix.EACCES)
					}
					return nil
				})
				require.ErrorIs(t, err, unix.EACCES)
				if fault.syscall == unix.SYS_PREAD64 {
					require.ErrorIs(t, err, errDRWAProvenanceReadFailed)
				}
			})
			requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
			require.NoError(t, f.unit.Close())
			reopened := openSyntheticOriginalOutput(t, path, 1, false)
			_, err := reopened.unit.readOriginalGenerationProvenance(reopened.expected, reopened.m, reopened.h)
			require.ErrorIs(t, err, errDRWAProvenanceMissing)
		})
	}
}
