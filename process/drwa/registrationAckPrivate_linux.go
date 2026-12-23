//go:build linux

package drwa

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// This path is in the existing operator's isolated private tmpfs, never in
// the public REST router or a persisted native database.
const registrationPrivateSocket = "/tmp/drwa-registration-admin-ack.sock"

type registrationClientGrant struct {
	Command      string                   `json:"command_sha256"`
	Manifest     string                   `json:"manifest_sha256"`
	ReleaseMount uint64                   `json:"release_mount_id"`
	Role         string                   `json:"role"`
	Runtime      string                   `json:"runtime_sha256"`
	Startup      string                   `json:"startup_record_sha256"`
	Subject      registrationLocalSubject `json:"subject"`
}

type registrationPrivateContext struct {
	manifest, runtime, startup, command string
	node, script                        string
	release                             uint64
}

func registrationPrivateDigest(path string, expected string) bool {
	ok, _ := registrationPrivateDigestRead(path, expected)
	return ok
}

func registrationPrivateDigestRead(path string, expected string) (bool, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false, nil
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil {
		return false, registrationLocalReadFault("registration private digest path", e)
	}
	info, ie := os.Stat(path)
	if ie != nil {
		return false, registrationLocalReadFault("registration private digest stat", ie)
	}
	if resolved != path || !info.Mode().IsRegular() {
		return false, nil
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return false, registrationLocalReadFault("registration private digest read", e)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == expected, nil
}

func registrationPrivateContextRead() (registrationPrivateContext, bool, error) {
	return registrationPrivateContextReadWithReader(os.ReadFile)
}

func registrationPrivateContextReadWithReader(readFile func(string) ([]byte, error)) (registrationPrivateContext, bool, error) {
	var out registrationPrivateContext
	if readFile == nil {
		return out, false, ErrRegistrationAckUnavailable
	}
	fd, e := unix.Open(registrationSourceRelease, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return out, false, nil
	}
	defer unix.Close(fd)
	release, e := registrationSourceStat(fd)
	if e != nil || !release.readonly {
		return out, false, keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
	}
	var admitted struct {
		Path string `json:"path"`
		SHA  string `json:"sha256"`
	}
	if _, e = registrationSourcePublishedRecord(fd, release.mount, "manifest.json", &admitted); e != nil {
		if errors.Is(e, errRegistrationSourceUnpublished) {
			// An ordinary or readiness package: no private service.
			return out, false, nil
		}
		return out, false, keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
	}
	matched, e := registrationPrivateDigestRead(admitted.Path, admitted.SHA)
	if e != nil {
		return out, false, e
	}
	if !matched {
		return out, false, ErrRegistrationAckUnavailable
	}
	raw, e := readFile(admitted.Path)
	var manifest registrationSourceManifest
	if e != nil {
		return out, false, registrationLocalReadFault("registration private manifest", e)
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return out, false, ErrRegistrationAckUnavailable
	}
	if manifest.LifecycleRuntime == "" {
		return out, false, nil
	}
	var operator struct {
		Mode   string `json:"mode"`
		Anchor string `json:"startup_anchor"`
	}
	if _, e = registrationSourceRecord(fd, release.mount, "operator.json", &operator); e != nil {
		return out, false, e
	}
	anchor := strings.SplitN(operator.Anchor, ":", 3)
	if len(anchor) != 3 || operator.Mode != "original" || operator.Anchor != manifest.Env["NATIVE_DRWA_STARTUP_RECORD"] ||
		anchor[0] != manifest.Members["node/config/drwa-startup-record.json"].SHA {
		return out, false, ErrRegistrationAckUnavailable
	}
	root := filepath.Dir(manifest.PackageRoot)
	if admitted.Path != filepath.Join(root, "manifest.json") {
		return out, false, ErrRegistrationAckUnavailable
	}
	index := filepath.Join(root, "lifecycle-runtime.sha256")
	matched, e = registrationPrivateDigestRead(index, manifest.LifecycleRuntime)
	if e != nil {
		return out, false, e
	}
	if !matched {
		return out, false, ErrRegistrationAckUnavailable
	}
	list, e := readFile(index)
	if e != nil {
		return out, false, registrationLocalReadFault("registration private runtime index", e)
	}
	members := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(string(list), "\n"), "\n") {
		fields := strings.SplitN(line, "  ", 2)
		if len(fields) != 2 || members[fields[1]] != "" || filepath.IsAbs(fields[1]) || filepath.Clean(fields[1]) != fields[1] ||
			strings.HasPrefix(fields[1], "../") {
			return out, false, ErrRegistrationAckUnavailable
		}
		if _, e = registrationHex(fields[0], 32); e != nil {
			return out, false, e
		}
		members[fields[1]] = fields[0]
	}
	const command = "runner-source/scripts/drwa-localnet-admin-ack-only.mjs"
	script := filepath.Join(root, command)
	nodePath := filepath.Join(root, "runner-node.txt")
	for _, item := range []struct{ path, digest string }{
		{script, members[command]}, {nodePath, members["runner-node.txt"]},
		{filepath.Join(root, "lifecycle-proof.py"), members["lifecycle-proof.py"]},
	} {
		matched, e = registrationPrivateDigestRead(item.path, item.digest)
		if e != nil {
			return out, false, e
		}
		if !matched {
			return out, false, ErrRegistrationAckUnavailable
		}
	}
	nodeRaw, e := readFile(nodePath)
	node := strings.TrimSpace(string(nodeRaw))
	if e != nil {
		return out, false, registrationLocalReadFault("registration private node path", e)
	}
	if !filepath.IsAbs(node) || filepath.Clean(node) != node {
		return out, false, ErrRegistrationAckUnavailable
	}
	return registrationPrivateContext{manifest: admitted.SHA, runtime: manifest.LifecycleRuntime, startup: anchor[0],
		command: members[command], node: node, script: script, release: release.mount}, true, nil
}

func registrationPrivatePeer(conn *net.UnixConn, expected registrationPrivateContext) error {
	actual, enabled, err := registrationPrivateContextRead()
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if !enabled || actual != expected {
		return ErrRegistrationAckUnavailable
	}
	var cred *unix.Ucred
	socket, err := conn.SyscallConn()
	if err != nil {
		return registrationLocalReadFault("registration private peer socket", err)
	}
	var credErr error
	if err = socket.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return registrationLocalReadFault("registration private peer credentials", err)
	}
	if credErr != nil {
		return registrationLocalReadFault("registration private peer credentials", credErr)
	}
	if cred == nil {
		return ErrRegistrationAckUnavailable
	}
	fd, err := unix.Open(registrationSourceRelease, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return registrationLocalReadFault("registration private peer release", err)
	}
	defer unix.Close(fd)
	var grant registrationClientGrant
	raw, err := registrationSourcePublishedRecord(fd, actual.release, "registration-admin-ack-only.json", &grant)
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	canonical, ce := json.MarshalIndent(grant, "", "  ")
	if ce != nil || !bytes.Equal(raw, append(canonical, '\n')) ||
		grant.Role != "registration-admin-ack-only" || grant.Manifest != actual.manifest || grant.Runtime != actual.runtime ||
		grant.Startup != actual.startup || grant.Command != actual.command || grant.ReleaseMount != actual.release {
		return ErrRegistrationAckUnavailable
	}
	sub := grant.Subject
	if sub.PID <= 1 || int(cred.Pid) != sub.PID || int(cred.Uid) != sub.UID || int(cred.Gid) != sub.GID ||
		sub.UID != os.Geteuid() || sub.GID != os.Getegid() || sub.StartTicks == 0 {
		return ErrRegistrationAckUnavailable
	}
	proc := fmt.Sprintf("/proc/%d", sub.PID)
	ticks, err := registrationSourceTicks(proc)
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if ticks != sub.StartTicks {
		return ErrRegistrationAckUnavailable
	}
	for _, ns := range []struct{ name, value string }{{"mnt", sub.MountNS}, {"net", sub.NetNS}, {"pid", sub.PIDNS}, {"user", sub.UserNS}} {
		process, e := os.Readlink(proc + "/ns/" + ns.name)
		if e != nil {
			return registrationLocalReadFault("registration private peer namespace", e)
		}
		self, se := os.Readlink("/proc/self/ns/" + ns.name)
		if se != nil {
			return registrationLocalReadFault("registration private self namespace", se)
		}
		if process != self || process != ns.value {
			return ErrRegistrationAckUnavailable
		}
	}
	process, e := os.Stat(proc + "/exe")
	if e != nil {
		return registrationLocalReadFault("registration private peer image", e)
	}
	image, ie := os.Stat(actual.node)
	if ie != nil {
		return registrationLocalReadFault("registration private admitted image", ie)
	}
	if !os.SameFile(process, image) {
		return ErrRegistrationAckUnavailable
	}
	argv, e := os.ReadFile(proc + "/cmdline")
	if e != nil {
		return registrationLocalReadFault("registration private peer command", e)
	}
	matched, e := registrationPrivateDigestRead(actual.script, actual.command)
	if e != nil {
		return e
	}
	if !bytes.Equal(argv, []byte(actual.node+"\x00"+actual.script+"\x00")) || !matched {
		return ErrRegistrationAckUnavailable
	}
	ticks, err = registrationSourceTicks(proc)
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if ticks != sub.StartTicks {
		return ErrRegistrationAckUnavailable
	}
	return nil
}

// RegistrationAckPrivateListener owns only one native observer's private
// acquisition lifetime. No service is started in an ordinary/readiness package.
type RegistrationAckPrivateListener struct {
	listener       *net.UnixListener
	cancel         context.CancelFunc
	closed         chan struct{}
	producerClosed chan struct{}
	once           sync.Once
	mu             sync.Mutex
	active         *net.UnixConn
}

// StartPrivateRegistrationAckListener serves only the sealed lifecycle principal.
// The original node and private caller authority must both exist for any response.
func (s *RegistrationAckWitnessService) StartPrivateRegistrationAckListener() (*RegistrationAckPrivateListener, error) {
	if s == nil {
		return nil, nil
	}
	admission, enabled, err := registrationPrivateContextRead()
	if err != nil || !enabled {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: registrationPrivateSocket, Net: "unix"})
	if err != nil {
		return nil, registrationLocalReadFault("registration private listener", err)
	}
	listener.SetUnlinkOnClose(true)
	if err = os.Chmod(registrationPrivateSocket, 0600); err != nil {
		_ = listener.Close()
		return nil, registrationLocalReadFault("registration private listener mode", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	owner := &RegistrationAckPrivateListener{listener: listener, cancel: cancel, closed: make(chan struct{})}
	if s.producer != nil {
		owner.producerClosed = make(chan struct{})
		go func() { defer close(owner.producerClosed); s.runNativeRegistrationProducer(ctx) }()
		s.NotifyNativeRegistrationSettlement() // reconstruct from actual final state on cold start
	}
	go func() {
		defer close(owner.closed)
		for {
			conn, e := listener.AcceptUnix()
			if e != nil {
				return
			}
			owner.mu.Lock()
			if ctx.Err() != nil {
				owner.mu.Unlock()
				_ = conn.Close()
				return
			}
			owner.active = conn
			owner.mu.Unlock()
			s.servePrivateRegistration(ctx, conn, admission)
			owner.mu.Lock()
			owner.active = nil
			owner.mu.Unlock()
		}
	}()
	return owner, nil
}

func (s *RegistrationAckWitnessService) servePrivateRegistration(parent context.Context, conn *net.UnixConn, admission registrationPrivateContext) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if registrationPrivatePeer(conn, admission) != nil {
		return
	}
	reader := bufio.NewReaderSize(conn, 1024)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	var request struct {
		Token  string  `json:"token"`
		Effect string  `json:"effect"`
		Leg    *uint32 `json:"leg"`
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&request) != nil || request.Leg == nil {
		return
	}
	canonicalRequest, err := json.Marshal(request)
	if err != nil || !bytes.Equal(line, append(canonicalRequest, '\n')) {
		return
	}
	// This is a one-request channel. Client departure (or any further input)
	// cancels acquisition and the native node owner cancels it on shutdown.
	// The existing sealed operator controls its own runtime; DRWA obtains no
	// independent wall clock or time-source substitute for transport I/O.
	go func() {
		_, _ = reader.ReadByte()
		cancel()
	}()
	token, err := registrationHex(request.Token, 0)
	if err != nil {
		return
	}
	effect, err := registrationHex(request.Effect, 32)
	if err != nil {
		return
	}
	evidence, err := s.acquire(ctx, token, effect, *request.Leg)
	if err != nil || len(evidence) == 0 || ctx.Err() != nil || registrationPrivatePeer(conn, admission) != nil {
		return
	}
	// Existing native encoding only, with no separate public envelope or
	// serialization operation. Refusal is an empty closed response.
	_, _ = conn.Write(evidence)
}

func (s *RegistrationAckPrivateListener) Close() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() {
		s.cancel()
		_ = s.listener.Close()
		s.mu.Lock()
		if s.active != nil {
			_ = s.active.Close()
		}
		s.mu.Unlock()
		<-s.closed
		if s.producerClosed != nil {
			<-s.producerClosed
		}
	})
	return nil
}
