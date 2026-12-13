package processing

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"unsafe"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type syntheticDRWADirectoryCloseFault struct {
	drwaProvenanceDirectory
}

func (d syntheticDRWADirectoryCloseFault) close() error {
	return errors.Join(d.drwaProvenanceDirectory.close(), unix.EIO)
}

func TestDRWAOriginalGenerationProvenanceCloseErrorPropagation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	owner := &drwaIdentityLifecycle{}
	mode := qualA77IdentityFresh(f.identity)
	mode.startupCommitment = f.db.values[drwaStartupCommitmentKey]
	unit, err := owner.open(path, qualA77IdentityParameters(), f.identity, mode)
	require.NoError(t, err)
	unit.db = &qualA77CountingDB{drwaIdentityDB: unit.db, closeError: io.ErrClosedPipe}
	unit.provenance = syntheticDRWADirectoryCloseFault{unit.provenance}

	err = unit.Close()
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.ErrorIs(t, err, unix.EIO)
	require.Same(t, err, owner.failure)
	require.Same(t, err, unit.Close())
	require.Nil(t, unit.Domain())
	observation, readErr := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	requireDRWAProvenanceRefusal(t, observation, readErr, errDRWAProvenanceMissing)
	require.ErrorIs(t, readErr, io.ErrClosedPipe)
	require.ErrorIs(t, readErr, unix.EIO)

	mode.freshGenesis = false
	reopened, err := owner.open(path, qualA77IdentityParameters(), f.identity, mode)
	require.Nil(t, reopened)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.ErrorIs(t, err, unix.EIO)

	// The native close still released the underlying lock before the error was reported.
	newOwner := &drwaIdentityLifecycle{}
	reopened, err = newOwner.open(path, qualA77IdentityParameters(), f.identity, mode)
	require.NoError(t, err)
	require.NoError(t, reopened.Close())
}

type drwaSyscallArgument struct {
	index, value uint32
}

// Apply a syscall restriction to this subtest's OS thread. On Linux/amd64 the
// low word of seccomp_data.args[i] is at 16+8*i. The thread is retired when the
// subtest exits and must never be unlocked after installing the filter.
func denyDRWAProvenanceSyscall(t *testing.T, number uint32, argument *drwaSyscallArgument, fault unix.Errno) {
	t.Helper()
	runtime.LockOSThread()
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: number, Jf: 1},
	}
	if argument != nil {
		filter[1].Jf = 3
		filter = append(filter,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16 + 8*argument.index},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: argument.value, Jf: 1},
		)
	}
	filter = append(filter,
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(fault)},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	)
	program := &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// The kernel reads both the program header and its instruction buffer.
	var pinned runtime.Pinner
	pinned.Pin(program)
	pinned.Pin(program.Filter)
	defer pinned.Unpin()
	require.NoError(t, unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, unix.PR_SET_SECCOMP,
		unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(program)), 0, 0, 0)
	runtime.KeepAlive(program)
	runtime.KeepAlive(filter)
	require.Zerof(t, errno, "install seccomp filter: %v", errno)
}

//go:noinline
func withDRWAProvenanceStackDepth(depth int, fn func()) {
	if depth == 0 {
		fn()
		return
	}
	withDRWAProvenanceStackDepth(depth-1, fn)
}

// A relocated stack can leave the old SockFprog bytes intact, so a working
// filter alone does not distinguish the unsafe unix.Prctl pointer path.
// Guard the call expression that hands the header to the kernel as well.
func TestDRWAOriginalGenerationProvenanceFilterInstallerPointerPath(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	require.True(t, ok)
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Base(source), nil, 0)
	require.NoError(t, err)

	var installer *ast.FuncDecl
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok && function.Name.Name == "denyDRWAProvenanceSyscall" {
			installer = function
			break
		}
	}
	require.NotNil(t, installer)

	var direct, oldPath bool
	ast.Inspect(installer.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		packageName, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if packageName.Name == "unix" && selector.Sel.Name == "Prctl" && len(call.Args) > 0 {
			operation, ok := call.Args[0].(*ast.SelectorExpr)
			if ok && operation.Sel.Name == "PR_SET_SECCOMP" {
				oldPath = true
			}
		}
		if packageName.Name == "syscall" && selector.Sel.Name == "Syscall6" && len(call.Args) > 3 {
			// The conversion must be in the Syscall6 argument, where
			// go:uintptrkeepalive preserves its pointer across stack growth.
			conversion, ok := call.Args[3].(*ast.CallExpr)
			if !ok || len(conversion.Args) != 1 {
				return true
			}
			uintptrName, ok := conversion.Fun.(*ast.Ident)
			if !ok || uintptrName.Name != "uintptr" {
				return true
			}
			pointer, ok := conversion.Args[0].(*ast.CallExpr)
			if !ok || len(pointer.Args) != 1 {
				return true
			}
			unsafePointer, ok := pointer.Fun.(*ast.SelectorExpr)
			if !ok || unsafePointer.Sel.Name != "Pointer" {
				return true
			}
			unsafeName, ok := unsafePointer.X.(*ast.Ident)
			direct = ok && unsafeName.Name == "unsafe"
		}
		return true
	})
	require.False(t, oldPath, "seccomp header must not cross the splittable unix.Prctl wrapper")
	require.True(t, direct, "seccomp header pointer must be converted inside syscall.Syscall6")
}

func TestDRWAOriginalGenerationProvenanceFilterStackGrowth(t *testing.T) {
	group, err := unix.Getpgid(0)
	require.NoError(t, err)
	// Each subtest starts on a fresh goroutine at a different distance from a
	// stack-growth boundary. Check the installed filter's effect as well as
	// successful installation, leaving the parent thread unrestricted.
	for depth := range 256 {
		t.Run(strconv.Itoa(depth), func(t *testing.T) {
			withDRWAProvenanceStackDepth(depth, func() {
				denyDRWAProvenanceSyscall(t, unix.SYS_GETPGID, nil, unix.EIO)
				_, err := unix.Getpgid(0)
				require.ErrorIs(t, err, unix.EIO)
			})
		})
	}
	got, err := unix.Getpgid(0)
	require.NoError(t, err)
	require.Equal(t, group, got)
}

func TestDRWAOriginalGenerationProvenanceIdentityBindingKernelFaults(t *testing.T) {
	for _, tc := range []struct {
		name     string
		syscall  uint32
		argument drwaSyscallArgument
		fault    unix.Errno
	}{
		{"root directory open", unix.SYS_OPENAT, drwaSyscallArgument{index: 2, value: drwaDirectoryFlags}, unix.EMFILE},
		// unix.Stat uses newfstatat with flags 0. The earlier pathname and
		// component inspections use lstat or descriptor operations.
		{"procfs binding stat", unix.SYS_NEWFSTATAT, drwaSyscallArgument{index: 3, value: 0}, unix.ENOENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := newSyntheticDRWAProvenance(t, path, 1)
			identityPath, err := drwaIdentityPath(path)
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(identityPath, 0700))
			owner := &drwaIdentityLifecycle{}
			mode := qualA77IdentityFresh(f.identity)
			mode.startupCommitment = f.db.values[drwaStartupCommitmentKey]
			t.Run("refuses before opening the native DB", func(t *testing.T) {
				denyDRWAProvenanceSyscall(t, tc.syscall, &tc.argument, tc.fault)
				unit, err := owner.open(path, qualA77IdentityParameters(), f.identity, mode)
				require.Nil(t, unit)
				require.ErrorIs(t, err, tc.fault)
			})
			require.Nil(t, owner.unit)
			require.Nil(t, owner.failure)
			files, err := os.ReadDir(identityPath)
			require.NoError(t, err)
			require.Empty(t, files, "the native DB must not have been opened")
			openFDs, err := os.ReadDir("/proc/self/fd")
			require.NoError(t, err)
			for _, fd := range openFDs {
				target, linkErr := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
				if !errors.Is(linkErr, os.ErrNotExist) {
					require.NoError(t, linkErr)
					require.NotEqual(t, identityPath, target, "failed binding leaked the identity directory")
				}
			}
			unit, err := owner.open(path, qualA77IdentityParameters(), f.identity, mode)
			require.NoError(t, err)
			require.NoError(t, unit.Close())
		})
	}
}

func TestDRWAOriginalGenerationProvenanceMemberKernelFaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	f := newSyntheticDRWAProvenance(t, path, 1)
	unit := openSyntheticDRWAProvenanceUnit(t, path, f)
	writeSyntheticDRWAProvenanceFile(t, f, path)

	t.Run("checked member payload reopen", func(t *testing.T) {
		// os.Open uses O_RDONLY | O_CLOEXEC. The earlier path and capture opens
		// include O_PATH, so all checks up to the payload reopen still run.
		denyDRWAProvenanceSyscall(t, unix.SYS_OPENAT, &drwaSyscallArgument{index: 2, value: unix.O_RDONLY | unix.O_CLOEXEC}, unix.EACCES)
		observation, err := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
		requireDRWAProvenanceRefusal(t, observation, err, errDRWAProvenanceReadFailed)
		require.ErrorIs(t, err, unix.EACCES)
		var pathErr *os.PathError
		require.ErrorAs(t, err, &pathErr)
		require.Equal(t, "open", pathErr.Op)
		require.Equal(t, "/proc/self/fd", filepath.Dir(pathErr.Path))
	})

	capture, err := unit.provenance.openCapture()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, capture.close()) })
	t.Run("fresh member descriptor stat", func(t *testing.T) {
		// Start with an already opened capture so this fault affects the
		// member's fstat. The preceding no-follow fstatat still succeeds.
		denyDRWAProvenanceSyscall(t, unix.SYS_FSTAT, nil, unix.EIO)
		raw, err := readDRWAProvenanceValue(capture, drwaOriginalGenerationProvenanceKey, drwaOriginalGenerationMaxBytes())
		require.Nil(t, raw)
		requireDRWAProvenanceRefusal(t, nil, err, errDRWAProvenanceReadFailed)
		require.ErrorIs(t, err, unix.EIO)
	})

	observation, err := unit.readOriginalGenerationProvenance(f.expected, f.m, f.h)
	require.NoError(t, err)
	require.Equal(t, f.fields[8], observation.raw)
}
