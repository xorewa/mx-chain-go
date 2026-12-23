//go:build linux

package drwa

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/multiversx/mx-chain-go/vm"
)

// C20 (independent R3 check, TEST ONLY, scratch worktree).
//
// registrationSourceLive (registrationAckLocalSource_linux.go:199-306) has
// blocks that production reaches only when the subject or procfs changes
// between two reads of the same call. They are reachable, not dead: this
// test makes each one deterministic without a production change. In a
// re-executed child whose argv[0] is "./node" and that holds a loopback
// listener, the genuine live source is first accepted; then the same call is
// repeated on one locked OS thread carrying a seccomp filter (no TSYNC, so
// no other thread is affected; the thread ends with its goroutine):
//   - errno filter: newfstatat fails (only /proc/<pid>/exe uses it, 246-250)
//     or getdents64 fails (only /proc/<pid>/fd uses it, 289-292);
//   - user-notification filter: a supervisor goroutine on another thread
//     reads the path argument of each openat/readlinkat from /proc/self/mem
//     and fails only the one named read (EIO); every other call continues.

const c20SeamEnv = "C20_R3_SOURCE_LIVE_SEAM"

type c20SeamResult struct {
	Baseline, Faulted string
	BaselineErr       string
	NodeLocal, Exact  bool
	Unavailable, EIO  bool
	Text              string
	Failed            []string
}

type c20SeccompData struct {
	Nr   int32
	Arch uint32
	IP   uint64
	Args [6]uint64
}

type c20SeccompNotif struct {
	ID    uint64
	Pid   uint32
	Flags uint32
	Data  c20SeccompData
}

type c20SeccompResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

type c20SeccompAddFD struct {
	ID         uint64
	Flags      uint32
	SrcFD      uint32
	NewFD      uint32
	NewFDFlags uint32
}

// SECCOMP_ADDFD_FLAG_SEND (Linux 5.14): install the descriptor in the target
// and answer the notification with it as the system call's result.
const c20AddFDFlagSend = 1 << 1

// c20Filter installs a filter on the calling (locked) thread only. With
// notify it returns the listener descriptor.
func c20Filter(nr uintptr, notify bool) (int, error) {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return -1, err
	}
	const allow = 0x7fff0000
	action := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EIO))
	flags := uintptr(0)
	if notify {
		action, flags = unix.SECCOMP_RET_USER_NOTIF, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: uint32(nr)},
		{Code: unix.BPF_RET | unix.BPF_K, K: allow},
		{Code: unix.BPF_RET | unix.BPF_K, K: action},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	fd, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(&prog)))
	if e != 0 {
		return -1, e
	}
	return int(fd), nil
}

// c20Supervise answers every notification of listener: the path argument
// (args[1] of openat and readlinkat) is read from this process's memory,
// a matching path fails with EIO, every other call continues unchanged.
func c20Supervise(listener int, decide func(string) (bool, *os.File), failed *[]string, stop <-chan struct{}) {
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		return
	}
	defer mem.Close()
	for {
		// Poll first: a blocked RECV is not woken when the filtered thread
		// ends, so the supervisor stops on its own signal or on POLLHUP.
		fds := []unix.PollFd{{Fd: int32(listener), Events: unix.POLLIN}}
		ready, pollErr := unix.Poll(fds, 50)
		select {
		case <-stop:
			return
		default:
		}
		if pollErr == unix.EINTR || ready == 0 {
			continue
		}
		if pollErr != nil || fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 && fds[0].Revents&unix.POLLIN == 0 {
			return
		}
		var n c20SeccompNotif
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(listener), unix.SECCOMP_IOCTL_NOTIF_RECV, uintptr(unsafe.Pointer(&n))); e != 0 {
			select {
			case <-stop:
				return
			default:
				if e == unix.EINTR || e == unix.ENOENT {
					continue
				}
				return
			}
		}
		buf := make([]byte, 4096)
		read, _ := mem.ReadAt(buf, int64(n.Data.Args[1]))
		path := string(buf[:read])
		if i := strings.IndexByte(path, 0); i >= 0 {
			path = path[:i]
		}
		r := c20SeccompResp{ID: n.ID, Flags: unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE}
		hit, substitute := decide(path)
		if hit && substitute != nil {
			// The open returns a descriptor of the substitute content.
			*failed = append(*failed, path)
			a := c20SeccompAddFD{ID: n.ID, Flags: c20AddFDFlagSend, SrcFD: uint32(substitute.Fd()), NewFDFlags: unix.O_CLOEXEC}
			_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(listener), unix.SECCOMP_IOCTL_NOTIF_ADDFD, uintptr(unsafe.Pointer(&a)))
			continue
		}
		if hit {
			r = c20SeccompResp{ID: n.ID, Error: -int32(unix.EIO)}
			*failed = append(*failed, path)
		}
		_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(listener), unix.SECCOMP_IOCTL_NOTIF_SEND, uintptr(unsafe.Pointer(&r)))
	}
}

// c20OnFilteredThread runs call on one new locked OS thread that carries a
// filter for system call nr. Without decide every such call fails with EIO;
// with decide a supervisor on another thread answers each call. The thread
// is never unlocked, so it ends with its goroutine and the filter with it.
func c20OnFilteredThread(nr uintptr, decide func(string) (bool, *os.File), call func() error) (error, []string) {
	var failed []string
	done := make(chan error, 1)
	listenerFD := make(chan int, 1)
	go func() {
		runtime.LockOSThread()
		fd, e := c20Filter(nr, decide != nil)
		listenerFD <- fd
		if e != nil {
			done <- fmt.Errorf("filter: %w", e)
			return
		}
		done <- call()
	}()
	fd := <-listenerFD
	stop := make(chan struct{})
	supervised := make(chan struct{})
	if decide != nil && fd >= 0 {
		go func() { c20Supervise(fd, decide, &failed, stop); close(supervised) }()
	} else {
		close(supervised)
	}
	err := <-done
	close(stop)
	<-supervised
	if decide != nil && fd >= 0 {
		_ = unix.Close(fd)
	}
	return err, failed
}

// c20Nth fails (or substitutes) only the n-th call whose path is path.
func c20Nth(path string, n int, substitute *os.File) func(string) (bool, *os.File) {
	seen := 0
	return func(p string) (bool, *os.File) {
		if p != path {
			return false, nil
		}
		seen++
		return seen == n, substitute
	}
}

var c20Seams = map[string]struct {
	nr     uintptr
	notify bool
	match  func(string) bool
	kind   string
}{
	"image":       {unix.SYS_NEWFSTATAT, false, nil, "registration source image"},
	"descriptors": {unix.SYS_GETDENTS64, false, nil, "registration source descriptors"},
	"self-ns": {unix.SYS_READLINKAT, true, func(p string) bool { return p == "/proc/self/ns/mnt" },
		"registration current namespace"},
	"status": {unix.SYS_OPENAT, true, func(p string) bool { return strings.HasSuffix(p, "/status") },
		"registration source process status"},
	"command": {unix.SYS_OPENAT, true, func(p string) bool { return strings.HasSuffix(p, "/cmdline") },
		"registration source command"},
	"listener": {unix.SYS_OPENAT, true, func(p string) bool { return strings.HasSuffix(p, "/net/tcp") },
		"registration source listener metadata"},
	// 237-239: the subject's status names another effective UID, as a real
	// setuid or credential-changing process of this user does. The open of
	// /proc/<pid>/status returns that content; nothing else differs.
	"other-euid": {unix.SYS_OPENAT, true, func(p string) bool { return strings.HasSuffix(p, "/status") }, ""},
}

func c20SeamChild(mode, root string) c20SeamResult {
	var out c20SeamResult
	fail := func(err error) c20SeamResult { out.BaselineErr = err.Error(); return out }
	seam, ok := c20Seams[mode]
	if !ok {
		return fail(fmt.Errorf("unknown mode %q", mode))
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fail(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	proc := fmt.Sprintf("/proc/%d", os.Getpid())
	ticks, err := registrationSourceTicks(proc)
	if err != nil {
		return fail(err)
	}
	sub := registrationLocalSubject{PID: os.Getpid(), UID: os.Geteuid(), GID: os.Getegid(), StartTicks: ticks}
	for _, ns := range []struct {
		name string
		dst  *string
	}{{"mnt", &sub.MountNS}, {"net", &sub.NetNS}, {"pid", &sub.PIDNS}, {"user", &sub.UserNS}} {
		if *ns.dst, err = os.Readlink("/proc/self/ns/" + ns.name); err != nil {
			return fail(err)
		}
	}
	grant := registrationLocalGrant{Subject: sub}
	role := registrationSourceRole{Argv: os.Args}
	out.Baseline, err = registrationSourceLive(grant, role, root, port, true)
	if err != nil {
		return fail(err)
	}
	var substitute *os.File
	if mode == "other-euid" {
		status, e := os.ReadFile(proc + "/status")
		if e != nil {
			return fail(e)
		}
		lines := strings.Split(string(status), "\n")
		for i, line := range lines {
			if f := strings.Fields(line); len(f) == 5 && f[0] == "Uid:" {
				f[2] = fmt.Sprint(os.Geteuid() + 1)
				lines[i] = strings.Join(f, "\t")
			}
		}
		if substitute, e = os.CreateTemp(root, "status"); e != nil {
			return fail(e)
		}
		defer substitute.Close()
		if _, e = substitute.WriteString(strings.Join(lines, "\n")); e != nil {
			return fail(e)
		}
		if _, e = substitute.Seek(0, 0); e != nil {
			return fail(e)
		}
	}
	var decide func(string) (bool, *os.File)
	if seam.notify {
		decide = func(p string) (bool, *os.File) { return seam.match(p), substitute }
	}
	err, out.Failed = c20OnFilteredThread(seam.nr, decide, func() error {
		got, e := registrationSourceLive(grant, role, root, port, true)
		out.Faulted = got
		return e
	})
	out.Unavailable, out.EIO = errors.Is(err, ErrRegistrationAckUnavailable), errors.Is(err, unix.EIO)
	out.NodeLocal = vm.ClassOfDRWAError(err) == vm.DRWANodeLocal
	out.Exact = err == ErrRegistrationAckUnavailable
	if err != nil {
		out.Text = err.Error()
	}
	return out
}

func TestC20R3RegistrationSourceLiveSyscallSeams(t *testing.T) {
	if spec := os.Getenv(c20SeamEnv); spec != "" {
		mode, root, _ := strings.Cut(spec, "|")
		raw, _ := json.Marshal(c20SeamChild(mode, root))
		fmt.Printf("C20RESULT %s\n", raw)
		return
	}
	image, err := os.Executable()
	require.NoError(t, err)
	for _, mode := range []string{"image", "descriptors", "self-ns", "status", "command", "listener", "other-euid"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(root, "node"), 0o700))
			require.NoError(t, os.Symlink(image, filepath.Join(root, "node", "node")))
			args := []string{"./node", "-test.run=^TestC20R3RegistrationSourceLiveSyscallSeams$", "-test.count=1"}
			if dir := regackNSCoverDir(); dir != "" {
				// The child's counters land in this test's own coverage
				// directory and are merged by the parent's coverage teardown.
				args = append(args, "-test.gocoverdir="+dir)
			}
			cmd := exec.Command(image)
			cmd.Args = args
			cmd.Env = append(os.Environ(), c20SeamEnv+"="+mode+"|"+root)
			raw, err := cmd.CombinedOutput()
			require.NoError(t, err, string(raw))
			var got c20SeamResult
			found := false
			for _, line := range strings.Split(string(raw), "\n") {
				if rest, ok := strings.CutPrefix(line, "C20RESULT "); ok {
					require.NoError(t, json.Unmarshal([]byte(rest), &got))
					found = true
				}
			}
			require.True(t, found, string(raw))
			require.Empty(t, got.BaselineErr, "control: the genuine live source is accepted first")
			require.NotEmpty(t, got.Baseline)
			require.Empty(t, got.Faulted)
			if mode == "other-euid" {
				require.True(t, got.Exact, "another effective UID is the deterministic refusal: %s", got.Text)
				require.False(t, got.NodeLocal)
				require.Len(t, got.Failed, 1, "exactly the status read was substituted: %v", got.Failed)
				return
			}
			require.True(t, got.NodeLocal, got.Text)
			require.True(t, got.Unavailable, got.Text)
			require.True(t, got.EIO, "the failed read keeps its cause: %s", got.Text)
			require.Contains(t, got.Text, c20Seams[mode].kind)
			if c20Seams[mode].notify {
				require.Len(t, got.Failed, 1, "exactly the one named read failed: %v", got.Failed)
			}
		})
	}
}
