//go:build linux && amd64

package node

import (
	"os"
	"runtime"
	"testing"
	"unsafe"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Inject a real kernel refusal on a dedicated locked OS thread. The
// filter adds a restriction for a single syscall, on that thread only.
// Per runtime.LockOSThread's contract, the thread is terminated when its
// subtest goroutine exits without unlocking; the parent remains unaffected.
func TestQualF5StatOriginalMountKernelRefusals(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name    string
		syscall uint32
		want    error
	}{
		{"fstatfs", unix.SYS_FSTATFS, unix.EPERM},
		{"statx", unix.SYS_STATX, drwa.ErrDeploymentIdentity},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := os.Open(dir)
			require.NoError(t, err)
			defer f.Close()
			runtime.LockOSThread()
			// Do not unlock: a filtered OS thread must never be returned
			// to the scheduler. The goroutine exits with the subtest.
			filter := []unix.SockFilter{
				{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // syscall number
				{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: c.syscall, Jf: 1},
				{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
				{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
			}
			program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
			require.NoError(t, unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
			require.NoError(t, unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0))
			runtime.KeepAlive(filter)
			runtime.KeepAlive(&program)
			got, err := statOriginalMount(int(f.Fd()), true)
			require.ErrorIs(t, err, c.want)
			require.Equal(t, originalMount{}, got)
		})
		// The ordinary parent thread is not affected by that refusal.
		f, err := os.Open(dir)
		require.NoError(t, err)
		got, err := statOriginalMount(int(f.Fd()), true)
		require.NoError(t, err)
		require.NotZero(t, got.mount)
		require.NoError(t, f.Close())
	}
}
