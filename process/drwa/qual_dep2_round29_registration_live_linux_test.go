//go:build linux

package drwa

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// An ordinary test process, even with available OS metadata, is not the
// admitted original release node. Verify refusal on stale process data
// and a missing release executable. No role or grant is installed.
func TestDep2Round29RegistrationSourceRejectsStaleOrUnreleasedProcess(t *testing.T) {
	ticks, err := registrationSourceTicks("/proc/self")
	require.NoError(t, err)
	require.Positive(t, ticks)
	subject := registrationLocalSubject{PID: os.Getpid(), UID: os.Geteuid(), GID: os.Getegid(), StartTicks: ticks}
	for _, ns := range []struct {
		path string
		dst  *string
	}{
		{"mnt", &subject.MountNS}, {"net", &subject.NetNS}, {"user", &subject.UserNS}, {"pid", &subject.PIDNS},
	} {
		*ns.dst, err = os.Readlink("/proc/self/ns/" + ns.path)
		require.NoError(t, err)
		require.NotEmpty(t, *ns.dst)
	}
	// No executable, startup record, deployment identity or observer role
	// exists in this empty directory. An ordinary PID cannot act as one.
	root := t.TempDir()
	for _, tc := range []struct {
		name string
		edit func(*registrationLocalSubject)
	}{
		{"stale start time", func(s *registrationLocalSubject) { s.StartTicks++ }},
		{"unavailable mount namespace", func(s *registrationLocalSubject) { s.MountNS = "" }},
		{"unavailable network namespace", func(s *registrationLocalSubject) { s.NetNS = "" }},
		{"unavailable user namespace", func(s *registrationLocalSubject) { s.UserNS = "" }},
		{"unavailable process namespace", func(s *registrationLocalSubject) { s.PIDNS = "" }},
		{"ordinary process with no release executable", func(*registrationLocalSubject) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detached := subject
			tc.edit(&detached)
			identity, err := registrationSourceLive(registrationLocalGrant{Subject: detached}, registrationSourceRole{}, root, 0, true)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Empty(t, identity)
		})
	}
	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries)
}
