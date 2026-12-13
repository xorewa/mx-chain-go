//go:build linux && amd64

package processing

import (
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDRWAOriginalOutputKernelWalkRefusals(t *testing.T) {
	path := t.TempDir()
	for _, tc := range []struct {
		name   string
		number uint32
		cause  unix.Errno
	}{
		{"root open", unix.SYS_OPENAT, unix.EACCES},
		{"ancestor stat", unix.SYS_FSTAT, unix.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filterX20KernelCall(t, tc.number, nil, tc.cause)
			ancestors, err := walkDRWAOriginalOutputPath(path)
			require.ErrorIs(t, err, tc.cause)
			require.Nil(t, ancestors)
		})
	}

	ancestors, err := walkDRWAOriginalOutputPath(path)
	require.NoError(t, err)
	require.NotEmpty(t, ancestors)
}

func TestDRWAOriginalOutputKernelFaultDuringIdentityOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	params := qualA77IdentityParameters()
	identityPath, err := drwaIdentityPath(path)
	require.NoError(t, err)
	mode := qualA77IdentityFresh(f.identity)
	mode.startupCommitment = f.db.values[drwaStartupCommitmentKey]

	t.Run("ancestry stat after native DB open", func(t *testing.T) {
		// Measure the descriptor for the first output ancestry stat with the
		// real native DB and admitted directory open. The stat of the admitted
		// directory uses a different descriptor and must still succeed.
		statFD := probeX20OutputStatDescriptor(t, identityPath)
		filterX20KernelCall(t, unix.SYS_FSTAT, &statFD, unix.EIO)

		var owner drwaIdentityLifecycle
		unit, err := owner.open(path, params, f.identity, mode)
		require.ErrorIs(t, err, unix.EIO)
		require.Nil(t, unit)
		require.Nil(t, owner.unit)
		// Only a failure during or after the output pin marks this owner.
		// The exact cause is preserved before an admission or a retry.
		require.ErrorIs(t, owner.failure, unix.EIO)
		unit, err = owner.open(path, params, f.identity, mode)
		require.Nil(t, unit)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.ErrorIs(t, err, unix.EIO)
	})

	// A fresh open of the same native DB must acquire its real storage
	// lock. Neither identity nor startup was written by the failed owner.
	db, err := database.NewLevelDB(identityPath, params.BatchDelaySeconds, params.MaxBatchSize, params.MaxOpenFiles, params.BloomFilterBitsPerKey)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	for _, key := range []string{drwa.DeploymentIdentityRecord, drwaStartupCommitmentKey} {
		value, err := db.Get([]byte(key))
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.Empty(t, value)
	}
	require.NoDirExists(t, filepath.Join(identityPath, drwaOriginalGenerationProvenanceKey))
}

func probeX20OutputStatDescriptor(t *testing.T, path string) uint32 {
	t.Helper()
	alias, directory, err := openDRWAIdentityDirectory(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, directory.close()) }()
	params := qualA77IdentityParameters()
	db, err := database.NewLevelDB(alias, params.BatchDelaySeconds, params.MaxBatchSize, params.MaxOpenFiles, params.BloomFilterBitsPerKey)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()

	root, err := unix.Open("/", drwaDirectoryFlags, 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, unix.Close(root)) }()
	name, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	ancestor, err := unix.Openat(root, name, drwaDirectoryFlags, 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, unix.Close(ancestor)) }()
	require.NotEqual(t, directory.fd, ancestor)
	return uint32(ancestor)
}

// Use the kernel to return the chosen errno on a subtest's dedicated OS
// thread. On amd64 the low word of the first seccomp argument is at byte 16.
func filterX20KernelCall(t *testing.T, number uint32, fd *uint32, cause unix.Errno) {
	t.Helper()
	filterOriginalCaptureKernelCall(t, number, 0, fd, true, cause)
}

func filterOriginalCaptureKernelCall(t *testing.T, number, argument uint32, value *uint32, denyMatching bool, cause unix.Errno) {
	t.Helper()
	runtime.LockOSThread()
	// The subtest goroutine exits with its filtered thread still locked.
	// The Go runtime retires that thread instead of reusing it.
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: number, Jt: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	if value != nil {
		jump := unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: *value, Jt: 1}
		if !denyMatching {
			jump.Jt, jump.Jf = 0, 1
		}
		filter = append(filter,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16 + 8*argument},
			jump,
			unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		)
	}
	filter = append(filter, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(cause)})
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	var pinned runtime.Pinner
	pinned.Pin(program.Filter)
	pinned.Pin(&program)
	defer pinned.Unpin()

	require.NoError(t, unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
	_, _, errno := syscall.Syscall6(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER,
		uintptr(unsafe.Pointer(&program)), 0, 0, 0)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(&program)
	require.Zero(t, errno, "install seccomp filter: %v", errno)
}
