//go:build linux

package drwa

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// These are real local authority reads on an otherwise empty temporary tree.
// No release, socket, principal, or transaction is created by this test.
func TestY11RegistrationLocalReadFaultClass(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent")
	t.Run("stat", func(t *testing.T) {
		_, err := registrationSourceTicks(missing)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.True(t, errors.Is(err, os.ErrNotExist))
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("directory", func(t *testing.T) {
		_, err := registrationSourceDirectory(missing)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.True(t, errors.Is(err, os.ErrNotExist))
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("descriptor stat", func(t *testing.T) {
		_, err := registrationSourceStat(-1)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("record", func(t *testing.T) {
		var out struct{}
		_, err := registrationSourceRecord(-1, 0, "missing.json", &out)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("live expected image", func(t *testing.T) {
		ticks, err := registrationSourceTicks("/proc/self")
		require.NoError(t, err)
		subject := registrationLocalSubject{PID: os.Getpid(), UID: os.Geteuid(), GID: os.Getegid(), StartTicks: ticks}
		for _, ns := range []struct {
			name  string
			value *string
		}{
			{"mnt", &subject.MountNS}, {"net", &subject.NetNS}, {"user", &subject.UserNS}, {"pid", &subject.PIDNS},
		} {
			*ns.value, err = os.Readlink("/proc/self/ns/" + ns.name)
			require.NoError(t, err)
		}
		_, err = registrationSourceLive(registrationLocalGrant{Subject: subject}, registrationSourceRole{}, dir, 0, true)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.ErrorIs(t, err, os.ErrNotExist)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
}
