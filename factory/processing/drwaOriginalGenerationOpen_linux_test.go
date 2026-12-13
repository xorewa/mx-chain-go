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
	writeSyntheticDRWAProvenanceFiles(t, f, filepath.Join(outside, "chain"))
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

	writeSyntheticDRWAProvenanceFiles(t, f, filepath.Join(moved, "chain"))
	observation, err = unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	require.NoError(t, err)
	require.Equal(t, f.fields[8], observation.raw)

	// The admitted native DB still works through the same directory handle.
	identity, err := unit.db.Get([]byte(drwa.DeploymentIdentityRecord))
	require.NoError(t, err)
	require.Equal(t, f.identity.Raw(), identity)
}

func TestDRWAOriginalGenerationProvenanceUntrustedFileKinds(t *testing.T) {
	for _, kind := range []string{"capture symlink", "member symlink", "hard link", "FIFO"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			unit := openSyntheticDRWAProvenanceUnit(t, path, f)
			dir := writeSyntheticDRWAProvenanceFiles(t, f, path)
			member := filepath.Join(dir, drwaOriginalGenerationProvenanceKey)
			switch kind {
			case "capture symlink":
				require.NoError(t, os.Rename(dir, dir+"-outside"))
				require.NoError(t, os.Symlink(dir+"-outside", dir))
			case "member symlink":
				require.NoError(t, os.Rename(member, member+"-other"))
				require.NoError(t, os.Symlink(member+"-other", member))
			case "hard link":
				require.NoError(t, os.Link(member, filepath.Join(filepath.Dir(path), "outside-link")))
			case "FIFO":
				require.NoError(t, os.Remove(member))
				require.NoError(t, unix.Mkfifo(member, 0600))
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
	for _, change := range []string{"capture directory", "removed capture", "member inode", "member hard link"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			unit := openSyntheticDRWAProvenanceUnit(t, path, f)
			dir := writeSyntheticDRWAProvenanceFiles(t, f, path)
			member := filepath.Join(dir, drwaOriginalGenerationProvenanceKey)
			unit.provenance = syntheticDRWABindingChangeDirectory{drwaProvenanceDirectory: unit.provenance, change: func() {
				switch change {
				case "capture directory":
					require.NoError(t, os.Rename(dir, dir+"-admitted"))
					writeSyntheticDRWAProvenanceFiles(t, f, path)
				case "removed capture":
					require.NoError(t, os.Rename(dir, dir+"-admitted"))
				case "member inode":
					require.NoError(t, os.Rename(member, member+"-admitted"))
					require.NoError(t, os.WriteFile(member, f.db.values[drwaOriginalGenerationProvenanceKey], 0600))
				case "member hard link":
					require.NoError(t, os.Link(member, filepath.Join(filepath.Dir(path), "outside-link")))
				}
			}}
			observation, err := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
			requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceTorn)
		})
	}
}

func TestDRWAOriginalGenerationProvenanceMemberOpenFailures(t *testing.T) {
	for _, fault := range []string{"member disappeared", "member became symlink", "directory descriptor failed"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			unit := openSyntheticDRWAProvenanceUnit(t, path, f)
			dir := writeSyntheticDRWAProvenanceFiles(t, f, path)
			opened, err := unit.provenance.openCapture()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, opened.close()) })
			capture := opened.(*drwaProvenanceFiles)
			key := drwaOriginalGenerationProvenanceKey
			var inspected unix.Stat_t
			require.NoError(t, unix.Fstatat(capture.fd, key, &inspected, unix.AT_SYMLINK_NOFOLLOW))
			want := errDRWAProvenanceTorn
			var cause error
			switch fault {
			case "member disappeared":
				require.NoError(t, os.Remove(filepath.Join(dir, key)))
				cause = unix.ENOENT
			case "member became symlink":
				member := filepath.Join(dir, key)
				require.NoError(t, os.Rename(member, member+"-original"))
				require.NoError(t, os.Symlink(member+"-original", member))
			case "directory descriptor failed":
				capture = &drwaProvenanceFiles{fd: -1}
				want, cause = errDRWAProvenanceReadFailed, unix.EBADF
			}
			raw, err := capture.readMember(key, drwaOriginalGenerationMaxBytes(), inspected)
			require.Nil(t, raw)
			require.Error(t, err)
			err = drwaProvenanceReadError(key, err)
			requireDRWAProvenanceRefusal(t, nil, err, want)
			if cause != nil {
				require.ErrorIs(t, err, cause)
			}
		})
	}
}

func TestDRWAOriginalGenerationProvenanceFailedIdentityAdmission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	unit := openSyntheticDRWAProvenanceUnit(t, path, f)
	writeSyntheticDRWAProvenanceFiles(t, f, path)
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
			dir := writeSyntheticDRWAProvenanceFiles(t, f, path)
			admitted := unit.provenance.(*drwaIdentityDirectory)
			want := errDRWAProvenanceTorn
			switch fault {
			case "identity descriptor failed":
				unit.provenance = &drwaIdentityDirectory{fd: -1, admitted: admitted.admitted}
				want = errDRWAProvenanceReadFailed
			case "different identity directory":
				foreignPath := filepath.Join(t.TempDir(), "foreign")
				writeSyntheticDRWAProvenanceFiles(t, f, foreignPath)
				fd, err := unix.Open(filepath.Join(foreignPath, drwa.DeploymentIdentityRecord), drwaDirectoryFlags, 0)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
				unit.provenance = &drwaIdentityDirectory{fd: fd, admitted: admitted.admitted}
			case "missing companion":
				require.NoError(t, os.Remove(filepath.Join(dir, drwaStartupCommitmentKey)))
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
