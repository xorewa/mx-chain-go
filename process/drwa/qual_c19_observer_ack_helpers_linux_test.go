//go:build linux

package drwa

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The published-record reader on a real directory: an absent published
// record is a refusal without the node-local marker; the same absence of a
// record the node requires (registrationSourceRecord) keeps its class; any
// other open failure of a published record stays node-local.
func TestC19RegistrationPublishedRecordAbsence(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { _ = unix.Close(fd) }()
	var out struct{}
	_, err = registrationSourcePublishedRecord(fd, 0, "manifest.json", &out)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.ErrorIs(t, err, errRegistrationSourceUnpublished)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))

	_, err = registrationSourceRecord(fd, 0, "operator.json", &out)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NotErrorIs(t, err, errRegistrationSourceUnpublished)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))

	_, err = registrationSourcePublishedRecord(-1, 0, "manifest.json", &out)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.NotErrorIs(t, err, errRegistrationSourceUnpublished)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))

	// A present but unreadable-as-record entry (a directory) is a refusal of
	// its content, not an absence.
	require.NoError(t, os.Mkdir(filepath.Join(dir, "observer0.json"), 0o755))
	_, err = registrationSourcePublishedRecord(fd, 0, "observer0.json", &out)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.NotErrorIs(t, err, errRegistrationSourceUnpublished)
}

// The subject-gone rule applies only to a peer role's process entry: this
// node's own process entry absent keeps the node-local class.
func TestC19RegistrationSubjectGone(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	_, err := registrationSourceTicks(missing)
	require.True(t, registrationSourceSubjectGone(err, false))
	require.False(t, registrationSourceSubjectGone(err, true))
	require.False(t, registrationSourceSubjectGone(nil, false))
	require.False(t, registrationSourceSubjectGone(vm.DRWALocalRecordFault("test-only", unix.EIO), false))
	require.True(t, registrationSourceSubjectGone(&os.PathError{Op: "readlink", Path: "/proc/1/ns/mnt", Err: unix.ESRCH}, false))
}
