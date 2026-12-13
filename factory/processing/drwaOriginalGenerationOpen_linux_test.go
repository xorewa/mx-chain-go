package processing

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDRWAOriginalGenerationProvenanceAncestorReplacement(t *testing.T) {
	base := t.TempDir()
	ancestor := filepath.Join(base, "parent")
	path := filepath.Join(ancestor, "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	unit := openSyntheticDRWAProvenanceUnit(t, path, f)
	moved := ancestor + "-admitted"
	outside := filepath.Join(base, "outside")
	writeSyntheticDRWAProvenanceFile(t, f, filepath.Join(outside, "chain"))
	require.NoError(t, os.Rename(ancestor, moved))
	require.NoError(t, os.Symlink(outside, ancestor))

	// The original pathname now leads to byte-identical, pinned synthetic data
	// outside the admitted identity unit. The unmodified unit has no capture.
	observation, err := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceMissing)
	alias, directory, err := openDRWAIdentityDirectory(filepath.Join(path, drwa.DeploymentIdentityRecord))
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.Empty(t, alias)
	require.Nil(t, directory)

	writeSyntheticDRWAProvenanceFile(t, f, filepath.Join(moved, "chain"))
	observation, err = unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	require.NoError(t, err)
	require.Equal(t, f.fields[8], observation.raw)

	// The admitted native DB still works through the same directory handle.
	identity, err := unit.db.Get([]byte(drwa.DeploymentIdentityRecord))
	require.NoError(t, err)
	require.Equal(t, f.identity.Raw(), identity)
}

func TestDRWAOriginalGenerationProvenanceUntrustedFileKinds(t *testing.T) {
	for _, kind := range []string{"symlink", "hard link", "FIFO", "legacy capture directory"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			unit := openSyntheticDRWAProvenanceUnit(t, path, f)
			capture := writeSyntheticDRWAProvenanceFile(t, f, path)
			switch kind {
			case "symlink":
				require.NoError(t, os.Rename(capture, capture+"-outside"))
				require.NoError(t, os.Symlink(capture+"-outside", capture))
			case "hard link":
				require.NoError(t, os.Link(capture, filepath.Join(filepath.Dir(path), "outside-link")))
			case "FIFO":
				require.NoError(t, os.Remove(capture))
				require.NoError(t, unix.Mkfifo(capture, 0600))
			case "legacy capture directory":
				require.NoError(t, os.Remove(capture))
				require.NoError(t, os.Mkdir(capture, 0700))
				for key, value := range f.db.values {
					require.NoError(t, os.WriteFile(filepath.Join(capture, key), value, 0600))
				}
			}
			observation, err := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceTorn)
		})
	}
}

type syntheticDRWABindingChangeDirectory struct {
	drwaProvenanceDirectory
	change func()
}

func (d syntheticDRWABindingChangeDirectory) openCapture() (drwaProvenanceCapture, error) {
	capture, err := d.drwaProvenanceDirectory.openCapture()
	return syntheticDRWABindingChangeCapture{drwaProvenanceCapture: capture, change: d.change}, err
}

type syntheticDRWABindingChangeCapture struct {
	drwaProvenanceCapture
	change func()
}

func (f syntheticDRWABindingChangeCapture) verifyBinding() error {
	f.change()
	return f.drwaProvenanceCapture.verifyBinding()
}

func TestDRWAOriginalGenerationProvenanceSubstitutionDuringVerification(t *testing.T) {
	for _, change := range []string{"capture inode", "removed capture", "capture symlink", "capture hard link"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			unit := openSyntheticDRWAProvenanceUnit(t, path, f)
			capture := writeSyntheticDRWAProvenanceFile(t, f, path)
			unit.provenance = syntheticDRWABindingChangeDirectory{drwaProvenanceDirectory: unit.provenance, change: func() {
				switch change {
				case "capture inode":
					require.NoError(t, os.Rename(capture, capture+"-admitted"))
					writeSyntheticDRWAProvenanceFile(t, f, path)
				case "removed capture":
					require.NoError(t, os.Rename(capture, capture+"-admitted"))
				case "capture symlink":
					require.NoError(t, os.Rename(capture, capture+"-admitted"))
					require.NoError(t, os.Symlink(capture+"-admitted", capture))
				case "capture hard link":
					require.NoError(t, os.Link(capture, filepath.Join(filepath.Dir(path), "outside-link")))
				}
			}}
			observation, err := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceTorn)
		})
	}
}

func TestDRWAOriginalGenerationProvenanceDescriptorOpenFailures(t *testing.T) {
	for _, fault := range []string{"different inode", "descriptor failed"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			unit := openSyntheticDRWAProvenanceUnit(t, path, f)
			capture := writeSyntheticDRWAProvenanceFile(t, f, path)
			admitted := unit.provenance.(*drwaIdentityDirectory)
			const name = drwaOriginalGenerationProvenanceKey
			var original unix.Stat_t
			require.NoError(t, unix.Fstatat(admitted.fd, name, &original, unix.AT_SYMLINK_NOFOLLOW))
			require.NoError(t, os.Rename(capture, capture+"-admitted"))
			writeSyntheticDRWAProvenanceFile(t, f, path)
			fd, err := unix.Openat(admitted.fd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
			want := errDRWAProvenanceTorn
			readFD := fd
			if fault == "descriptor failed" {
				readFD = -1
				want = unix.EBADF
			}
			got, err := openDRWAProvenanceDescriptor(readFD, original)
			require.Nil(t, got)
			require.ErrorIs(t, err, want)
		})
	}
}

func TestDRWAOriginalGenerationProvenanceFailedIdentityAdmission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	unit := openSyntheticDRWAProvenanceUnit(t, path, f)
	writeSyntheticDRWAProvenanceFile(t, f, path)
	require.NoError(t, unit.Close())

	mode := drwaIdentityMode{startEpoch: 18, genesisEpoch: 17, startupCommitment: bytes.Clone(f.db.values[drwaStartupCommitmentKey])}
	mode.startupCommitment[0] ^= 1
	owner := &drwaIdentityLifecycle{}
	refused, err := owner.open(path, qualA77IdentityParameters(), f.identity, mode)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.Nil(t, refused)
	require.Nil(t, owner.unit)
	require.Equal(t, err, owner.failure)
	observation, err := refused.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceMissing)

	// Failed admission released the native lock. The original synthetic
	// identity and matching commitment still open under a different owner.
	mode.startupCommitment[0] ^= 1
	valid := &drwaIdentityLifecycle{}
	reopened, err := valid.open(path, qualA77IdentityParameters(), f.identity, mode)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	observation, err = reopened.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	require.NoError(t, err)
	require.Equal(t, f.fields[8], observation.raw)
}

func TestDRWAOriginalGenerationProvenanceAdmittedDescriptorRefusals(t *testing.T) {
	for _, fault := range []string{"identity descriptor failed", "different identity directory", "missing companion", "unrecognised member"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			unit := openSyntheticDRWAProvenanceUnit(t, path, f)
			capturePath := writeSyntheticDRWAProvenanceFile(t, f, path)
			admitted := unit.provenance.(*drwaIdentityDirectory)
			want := errDRWAProvenanceTorn
			switch fault {
			case "identity descriptor failed":
				unit.provenance = &drwaIdentityDirectory{fd: -1, admitted: admitted.admitted}
				want = errDRWAProvenanceReadFailed
			case "different identity directory":
				foreignPath := filepath.Join(t.TempDir(), "foreign")
				writeSyntheticDRWAProvenanceFile(t, f, foreignPath)
				fd, err := unix.Open(filepath.Join(foreignPath, drwa.DeploymentIdentityRecord), drwaDirectoryFlags, 0)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
				unit.provenance = &drwaIdentityDirectory{fd: fd, admitted: admitted.admitted}
			case "missing companion":
				raw := f.db.values[drwaOriginalGenerationProvenanceKey]
				_, afterTag, ok := takeDRWAProvenanceField(raw)
				require.True(t, ok)
				_, afterIdentity, ok := takeDRWAProvenanceField(afterTag)
				require.True(t, ok)
				require.NoError(t, os.WriteFile(capturePath, raw[:len(raw)-len(afterIdentity)], 0600))
			case "unrecognised member":
				capture, err := admitted.openCapture()
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, capture.close()) })
				value, err := capture.readBounded("../CURRENT", drwaOriginalGenerationMaxBytes())
				require.Nil(t, value)
				require.ErrorIs(t, err, errDRWAProvenanceTorn)
				return
			}
			defer func() { unit.provenance = admitted }()
			observation, err := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, want)
			if fault == "identity descriptor failed" {
				require.ErrorIs(t, err, unix.EBADF)
			}
		})
	}
}

func TestDRWAOriginalGenerationProvenanceRetainedReadRespectsEachBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	fixture := openSyntheticOriginalOutput(t, path, 1, true)
	require.NoError(t, publishSyntheticOriginalOutput(fixture, nil))

	capture, err := fixture.unit.provenance.openCapture()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, capture.close()) })
	for _, key := range []string{drwaOriginalGenerationProvenanceKey, drwa.DeploymentIdentityRecord, drwaStartupCommitmentKey} {
		t.Run(key, func(t *testing.T) {
			expected := fixture.db.values[key]
			require.NotEmpty(t, expected)
			raw, err := capture.readBounded(key, len(expected))
			require.NoError(t, err)
			require.Equal(t, expected, raw)
			value, err := capture.readBounded(key, len(expected)-1)
			require.ErrorIs(t, err, errDRWAProvenanceOversize)
			require.Nil(t, value)
		})
	}
	require.NoError(t, capture.verifyBinding())
}

func TestDRWAOriginalGenerationProvenanceClosedCaptureCannotRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	fixture := openSyntheticOriginalOutput(t, path, 1, true)
	require.NoError(t, publishSyntheticOriginalOutput(fixture, nil))
	capture, err := fixture.unit.provenance.openCapture()
	require.NoError(t, err)
	require.NoError(t, capture.close())

	raw, err := readDRWAProvenanceValue(capture, drwaOriginalGenerationProvenanceKey, drwaOriginalGenerationMaxBytes())
	require.ErrorIs(t, err, os.ErrClosed)
	require.ErrorIs(t, err, errDRWAProvenanceReadFailed)
	require.Nil(t, raw)
	assertSyntheticOriginalOutput(t, fixture)
}
