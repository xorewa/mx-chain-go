//go:build linux

package drwa

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	resolved, e := filepath.EvalSymlinks(path)
	info, ie := os.Stat(path)
	if e != nil || ie != nil || resolved != path || !info.Mode().IsRegular() {
		return false
	}
	raw, e := os.ReadFile(path)
	sum := sha256.Sum256(raw)
	return e == nil && hex.EncodeToString(sum[:]) == expected
}

func registrationPrivateContextRead() (registrationPrivateContext, bool, error) {
	var out registrationPrivateContext
	fd, e := unix.Open(registrationSourceRelease, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return out, false, nil
	}
	defer unix.Close(fd)
	release, e := registrationSourceStat(fd)
	if e != nil || !release.readonly {
		return out, false, ErrRegistrationAckUnavailable
	}
	var admitted struct {
		Path string `json:"path"`
		SHA  string `json:"sha256"`
	}
	if _, e = registrationSourceRecord(fd, release.mount, "manifest.json", &admitted); e != nil {
		return out, false, nil
	}
	if !registrationPrivateDigest(admitted.Path, admitted.SHA) {
		return out, false, ErrRegistrationAckUnavailable
	}
	raw, e := os.ReadFile(admitted.Path)
	var manifest registrationSourceManifest
	if e != nil || json.Unmarshal(raw, &manifest) != nil {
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
	if !registrationPrivateDigest(index, manifest.LifecycleRuntime) {
		return out, false, ErrRegistrationAckUnavailable
	}
	list, e := os.ReadFile(index)
	if e != nil {
		return out, false, ErrRegistrationAckUnavailable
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
	if !registrationPrivateDigest(script, members[command]) || !registrationPrivateDigest(nodePath, members["runner-node.txt"]) ||
		!registrationPrivateDigest(filepath.Join(root, "lifecycle-proof.py"), members["lifecycle-proof.py"]) {
		return out, false, ErrRegistrationAckUnavailable
	}
	nodeRaw, e := os.ReadFile(nodePath)
	node := strings.TrimSpace(string(nodeRaw))
	if e != nil || !filepath.IsAbs(node) || filepath.Clean(node) != node {
		return out, false, ErrRegistrationAckUnavailable
	}
	return registrationPrivateContext{manifest: admitted.SHA, runtime: manifest.LifecycleRuntime, startup: anchor[0],
		command: members[command], node: node, script: script, release: release.mount}, true, nil
}

func registrationPrivatePeer(conn *net.UnixConn, expected registrationPrivateContext) error {
	actual, enabled, err := registrationPrivateContextRead()
	if err != nil || !enabled || actual != expected {
		return ErrRegistrationAckUnavailable
	}
	var cred *unix.Ucred
	socket, err := conn.SyscallConn()
	if err != nil {
		return ErrRegistrationAckUnavailable
	}
	if err = socket.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || cred == nil {
		return ErrRegistrationAckUnavailable
	}
	fd, err := unix.Open(registrationSourceRelease, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrRegistrationAckUnavailable
	}
	defer unix.Close(fd)
	var grant registrationClientGrant
	raw, err := registrationSourceRecord(fd, actual.release, "registration-admin-ack-only.json", &grant)
	canonical, ce := json.MarshalIndent(grant, "", "  ")
	if err != nil || ce != nil || !bytes.Equal(raw, append(canonical, '\n')) ||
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
	if err != nil || ticks != sub.StartTicks {
		return ErrRegistrationAckUnavailable
	}
	for _, ns := range []struct{ name, value string }{{"mnt", sub.MountNS}, {"net", sub.NetNS}, {"pid", sub.PIDNS}, {"user", sub.UserNS}} {
		process, e := os.Readlink(proc + "/ns/" + ns.name)
		self, se := os.Readlink("/proc/self/ns/" + ns.name)
		if e != nil || se != nil || process != self || process != ns.value {
			return ErrRegistrationAckUnavailable
		}
	}
	process, e := os.Stat(proc + "/exe")
	image, ie := os.Stat(actual.node)
	if e != nil || ie != nil || !os.SameFile(process, image) {
		return ErrRegistrationAckUnavailable
	}
	argv, e := os.ReadFile(proc + "/cmdline")
	if e != nil || !bytes.Equal(argv, []byte(actual.node+"\x00"+actual.script+"\x00")) || !registrationPrivateDigest(actual.script, actual.command) {
		return ErrRegistrationAckUnavailable
	}
	ticks, err = registrationSourceTicks(proc)
	if err != nil || ticks != sub.StartTicks {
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
		return nil, ErrRegistrationAckUnavailable
	}
	listener.SetUnlinkOnClose(true)
	if err = os.Chmod(registrationPrivateSocket, 0600); err != nil {
		_ = listener.Close()
		return nil, ErrRegistrationAckUnavailable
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
