//go:build linux

package drwa

// SYNTHETIC fixtures only: every release, grant, request and peer below is
// built inside the private namespace by qual_claude_cov_regack_ns_harness_test.go.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type regackNSContextCase struct {
	Name    string
	Enabled bool
	Err     string
	Context map[string]string
}

type regackNSContextResult struct {
	Release uint64
	Cases   []regackNSContextCase
}

func regackNSContextFields(c registrationPrivateContext) map[string]string {
	return map[string]string{"manifest": c.manifest, "runtime": c.runtime, "startup": c.startup, "command": c.command,
		"node": c.node, "script": c.script, "release": strconv.FormatUint(c.release, 10)}
}

func regackNSReadContext(name string) regackNSContextCase {
	actual, enabled, err := registrationPrivateContextRead()
	out := regackNSContextCase{Name: name, Enabled: enabled, Err: regackNSErr(err)}
	if actual != (registrationPrivateContext{}) {
		out.Context = regackNSContextFields(actual)
	}
	return out
}

// Each refusal changes exactly one input of the synthetic sealed release.
func regackNSContextRefusals() []struct {
	name string
	spec regackNSSpec
} {
	other := regackNSRoot + "/other/package"
	return []struct {
		name string
		spec regackNSSpec
	}{
		{"manifest-record-absent", regackNSSpec{override: map[string]*regackNSFile{regackNSStage + "/manifest.json": nil}}},
		{"manifest-record-group-writable", regackNSSpec{override: map[string]*regackNSFile{
			regackNSStage + "/manifest.json": {data: []byte(`{"path":"` + regackNSRoot + `/manifest.json","sha256":"00"}`), mode: 0o664}}}},
		{"admitted-digest-mismatch", regackNSSpec{admitted: func(a map[string]any) { a["sha256"] = regackNSSum([]byte("synthetic other")) }}},
		{"admitted-relative-path", regackNSSpec{admitted: func(a map[string]any) { a["path"] = "drwa-synthetic/manifest.json" }}},
		{"admitted-symlink", regackNSSpec{
			admitted: func(a map[string]any) { a["path"] = regackNSRoot + "/manifest-alias.json" },
			override: map[string]*regackNSFile{regackNSRoot + "/manifest-alias.json": {link: "manifest.json"}}}},
		{"admitted-manifest-not-json", regackNSSpec{
			admitted: func(a map[string]any) { a["sha256"] = regackNSSum([]byte("synthetic not json")) },
			override: map[string]*regackNSFile{regackNSRoot + "/manifest.json": {data: []byte("synthetic not json"), mode: 0o644}}}},
		{"lifecycle-runtime-absent", regackNSSpec{omitLifecycle: true}},
		{"operator-absent", regackNSSpec{override: map[string]*regackNSFile{regackNSStage + "/operator.json": nil}}},
		{"operator-mode", regackNSSpec{operator: func(o map[string]any) { o["mode"] = "replacement" }}},
		{"operator-anchor-env", regackNSSpec{manifest: func(m map[string]any) {
			m["operator_env"] = map[string]any{"NATIVE_DRWA_STARTUP_RECORD": "other"}
		}}},
		{"anchor-two-parts", regackNSSpec{
			operator: func(o map[string]any) {
				o["startup_anchor"] = strings.Join(strings.SplitN(o["startup_anchor"].(string), ":", 3)[:2], ":")
			},
			manifest: func(m map[string]any) {
				anchor := m["operator_env"].(map[string]any)["NATIVE_DRWA_STARTUP_RECORD"].(string)
				m["operator_env"] = map[string]any{"NATIVE_DRWA_STARTUP_RECORD": strings.Join(strings.SplitN(anchor, ":", 3)[:2], ":")}
			}}},
		{"anchor-member-digest", regackNSSpec{manifest: func(m map[string]any) {
			m["members"].(map[string]any)[regackNSStartup] = map[string]any{"sha256": regackNSSum([]byte("synthetic other"))}
		}}},
		{"admitted-path-not-package-parent", regackNSSpec{manifest: func(m map[string]any) { m["package_root"] = other }}},
		{"index-digest-mismatch", regackNSSpec{manifest: func(m map[string]any) {
			m["lifecycle_runtime_sha256"] = regackNSSum([]byte("synthetic other"))
		}}},
		{"index-absolute-member", regackNSSpec{indexTamper: func(l []string) []string {
			return append(l, regackNSSum(nil)+"  /absolute")
		}}},
		{"index-duplicate-member", regackNSSpec{indexTamper: func(l []string) []string { return append(l, l[0]) }}},
		{"index-parent-member", regackNSSpec{indexTamper: func(l []string) []string {
			return append(l, regackNSSum(nil)+"  ../outside")
		}}},
		{"index-unclean-member", regackNSSpec{indexTamper: func(l []string) []string {
			return append(l, regackNSSum(nil)+"  a//b")
		}}},
		{"index-one-space", regackNSSpec{indexTamper: func(l []string) []string {
			return append(l, regackNSSum(nil)+" single-space")
		}}},
		{"index-short-digest", regackNSSpec{indexTamper: func(l []string) []string { return append(l, "abcd  short") }}},
		{"script-digest-mismatch", regackNSSpec{override: map[string]*regackNSFile{
			regackNSScript: {data: []byte("// synthetic changed script\n"), mode: 0o644}}}},
		{"node-list-digest-mismatch", regackNSSpec{override: map[string]*regackNSFile{
			regackNSRoot + "/runner-node.txt": {data: []byte(regackNSOther + "\n"), mode: 0o644}}}},
		{"proof-absent", regackNSSpec{override: map[string]*regackNSFile{regackNSRoot + "/lifecycle-proof.py": nil}}},
		{"node-relative", regackNSSpec{
			indexTamper: func(l []string) []string {
				l[1] = regackNSSum([]byte("runner/node\n")) + "  runner-node.txt"
				return l
			},
			override: map[string]*regackNSFile{regackNSRoot + "/runner-node.txt": {data: []byte("runner/node\n"), mode: 0o644}}}},
	}
}

func TestQualClaudeCovRegackNSPrivateContextRead(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		var result regackNSContextResult
		result.Cases = append(result.Cases, regackNSReadContext("release-absent"))
		regackNSWrite(t, regackNSBuild(regackNSSpec{}))
		require.NoError(t, os.Symlink(regackNSStage, registrationSourceRelease))
		result.Cases = append(result.Cases, regackNSReadContext("release-symlink"))
		require.NoError(t, os.Remove(registrationSourceRelease))
		regackNSBindRelease(t, false)
		result.Cases = append(result.Cases, regackNSReadContext("release-writable"))
		regackNSRemountRelease(t, true)
		result.Release = regackNSMountID(t, registrationSourceRelease)
		result.Cases = append(result.Cases, regackNSReadContext("accepted"))
		for _, refusal := range regackNSContextRefusals() {
			regackNSWrite(t, regackNSBuild(refusal.spec))
			result.Cases = append(result.Cases, regackNSReadContext(refusal.name))
			if refusal.name == "proof-absent" {
				_, enabled, fault := registrationPrivateContextRead()
				require.False(t, enabled)
				require.ErrorIs(t, fault, os.ErrNotExist)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
			}
			if refusal.name == "manifest-record-absent" {
				// C19: an ordinary or readiness package publishes no
				// manifest record; the private service is not installed.
				actual, enabled, fault := registrationPrivateContextRead()
				require.False(t, enabled)
				require.NoError(t, fault)
				require.Equal(t, registrationPrivateContext{}, actual)
			}
			regackNSWrite(t, regackNSBuild(regackNSSpec{}))
		}
		result.Cases = append(result.Cases, regackNSReadContext("accepted-again"))
		regackNSEmit(result)
		return
	}
	var result regackNSContextResult
	regackNSSpawn(t, "", &result)
	tree := regackNSBuild(regackNSSpec{})
	require.NotZero(t, result.Release)
	accepted := map[string]string{"manifest": tree.manifestSHA, "runtime": tree.runtimeSHA, "startup": tree.startupSHA,
		"command": tree.commandSHA, "node": regackNSNode, "script": regackNSScript, "release": strconv.FormatUint(result.Release, 10)}
	expected := []regackNSContextCase{
		{Name: "release-absent"},
		{Name: "release-symlink"},
		{Name: "release-writable", Err: "unavailable"},
		{Name: "accepted", Enabled: true, Context: accepted},
	}
	disabledWithoutError := map[string]bool{"manifest-record-absent": true, "lifecycle-runtime-absent": true}
	for _, refusal := range regackNSContextRefusals() {
		c := regackNSContextCase{Name: refusal.name, Err: "unavailable"}
		if disabledWithoutError[refusal.name] {
			c.Err = ""
		}
		expected = append(expected, c)
	}
	expected = append(expected, regackNSContextCase{Name: "accepted-again", Enabled: true, Context: accepted})
	require.Equal(t, expected, result.Cases)
}

// The sealed inputs are real. The reader substitutes a real missing-file
// syscall at each second open, after the independent digest open succeeded.
func TestY11RegackNSPrivateSecondReadFaults(t *testing.T) {
	type result struct{ Paths []string }
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		regackNSWrite(t, regackNSBuild(regackNSSpec{}))
		regackNSBindRelease(t, true)
		_, enabled, err := registrationPrivateContextRead()
		require.NoError(t, err)
		require.True(t, enabled)
		var got result
		for _, path := range []string{regackNSRoot + "/manifest.json", regackNSRoot + "/lifecycle-runtime.sha256", regackNSRoot + "/runner-node.txt"} {
			seen := false
			_, enabled, err = registrationPrivateContextReadWithReader(func(actual string) ([]byte, error) {
				if actual == path {
					seen = true
					return os.ReadFile(regackNSRoot + "/missing-second-read")
				}
				return os.ReadFile(actual)
			})
			require.True(t, seen, path)
			require.False(t, enabled)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			got.Paths = append(got.Paths, path)
		}
		regackNSEmit(got)
		return
	}
	var got result
	regackNSSpawn(t, "", &got)
	require.Equal(t, []string{regackNSRoot + "/manifest.json", regackNSRoot + "/lifecycle-runtime.sha256", regackNSRoot + "/runner-node.txt"}, got.Paths)
}

// regackNSPrivateFixture installs the accepted release, the runner image and
// a running client whose grant names it. It returns the admitted context.
func regackNSPrivateFixture(t *testing.T, clientArgs ...string) (registrationPrivateContext, *regackNSClient, registrationClientGrant) {
	t.Helper()
	tree := regackNSBuild(regackNSSpec{})
	regackNSWrite(t, tree)
	release := regackNSBindRelease(t, true)
	regackNSBindFile(t, "/proc/self/exe", regackNSNode)
	require.NoError(t, os.WriteFile(regackNSOther, []byte("synthetic other image"), 0o755))
	admission, enabled, err := registrationPrivateContextRead()
	require.NoError(t, err)
	require.True(t, enabled)
	client := regackNSStartClient(t, clientArgs...)
	grant := registrationClientGrant{Command: tree.commandSHA, Manifest: tree.manifestSHA, ReleaseMount: release,
		Role: "registration-admin-ack-only", Runtime: tree.runtimeSHA, Startup: tree.startupSHA, Subject: regackNSSubject(t, client.pid())}
	regackNSWriteClientGrant(t, grant)
	return admission, client, grant
}

func regackNSWriteClientGrant(t *testing.T, grant registrationClientGrant) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(regackNSStage, "registration-admin-ack-only.json"), regackNSGrant(grant), 0o644))
}

type regackNSPeerResult struct {
	Cases map[string]string
	Order []string
}

func TestQualClaudeCovRegackNSPrivatePeer(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		admission, client, grant := regackNSPrivateFixture(t)
		sock, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "/tmp/synthetic-peer.sock"})
		require.NoError(t, err)
		defer sock.Close()
		result := regackNSPeerResult{Cases: map[string]string{}}
		check := func(name string, c *regackNSClient, expected registrationPrivateContext, before func(conn *net.UnixConn)) {
			require.Equal(t, "dialed", c.do(t, "dial /tmp/synthetic-peer.sock"))
			conn, err := sock.AcceptUnix()
			require.NoError(t, err)
			if before != nil {
				before(conn)
			}
			fault := registrationPrivatePeer(conn, expected)
			if name == "grant-absent" {
				// C19: the client grant is published only after the client
				// process exists; its absence is a refusal, not a fault.
				require.ErrorIs(t, fault, ErrRegistrationAckUnavailable)
				require.NotErrorIs(t, fault, os.ErrNotExist)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(fault))
			}
			result.Cases[name] = regackNSErr(fault)
			result.Order = append(result.Order, name)
			_ = conn.Close()
			require.Equal(t, "closed", c.do(t, "close"))
		}
		withGrant := func(name string, mutate func(g *registrationClientGrant)) {
			changed := grant
			mutate(&changed)
			regackNSWriteClientGrant(t, changed)
			check(name, client, admission, nil)
			regackNSWriteClientGrant(t, grant)
		}
		check("accepted", client, admission, nil)
		changed := admission
		changed.release++
		check("expected-context-differs", client, changed, nil)
		require.NoError(t, os.Rename(regackNSStage+"/manifest.json", regackNSStage+"/manifest.json.hidden"))
		check("context-disabled", client, admission, nil)
		require.NoError(t, os.Rename(regackNSStage+"/manifest.json.hidden", regackNSStage+"/manifest.json"))
		check("connection-closed", client, admission, func(conn *net.UnixConn) { _ = conn.Close() })
		result.Cases["connection-without-socket"] = regackNSErr(registrationPrivatePeer(&net.UnixConn{}, admission))
		result.Order = append(result.Order, "connection-without-socket")
		require.NoError(t, os.Remove(regackNSStage+"/registration-admin-ack-only.json"))
		check("grant-absent", client, admission, nil)
		compact, err := json.Marshal(grant)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(regackNSStage+"/registration-admin-ack-only.json", append(compact, '\n'), 0o644))
		check("grant-not-canonical", client, admission, nil)
		regackNSWriteClientGrant(t, grant)
		withGrant("grant-role", func(g *registrationClientGrant) { g.Role = "registration-admin" })
		withGrant("grant-manifest", func(g *registrationClientGrant) { g.Manifest = g.Runtime })
		withGrant("grant-runtime", func(g *registrationClientGrant) { g.Runtime = g.Manifest })
		withGrant("grant-startup", func(g *registrationClientGrant) { g.Startup = g.Command })
		withGrant("grant-command", func(g *registrationClientGrant) { g.Command = g.Startup })
		withGrant("grant-release-mount", func(g *registrationClientGrant) { g.ReleaseMount++ })
		withGrant("subject-pid-one", func(g *registrationClientGrant) { g.Subject.PID = 1 })
		withGrant("subject-pid-other", func(g *registrationClientGrant) { g.Subject.PID = os.Getpid() })
		withGrant("subject-uid", func(g *registrationClientGrant) { g.Subject.UID = 1 })
		withGrant("subject-gid", func(g *registrationClientGrant) { g.Subject.GID = 1 })
		withGrant("subject-start-ticks-zero", func(g *registrationClientGrant) { g.Subject.StartTicks = 0 })
		withGrant("subject-start-ticks", func(g *registrationClientGrant) { g.Subject.StartTicks++ })
		withGrant("subject-mount-namespace", func(g *registrationClientGrant) { g.Subject.MountNS = "mnt:[1]" })
		withGrant("subject-user-namespace", func(g *registrationClientGrant) { g.Subject.UserNS = "user:[1]" })
		// The runner image path now names a different synthetic file.
		regackNSBindFile(t, regackNSOther, regackNSNode)
		check("runner-image-replaced", client, admission, nil)
		regackNSUnmount(t, regackNSNode)
		// A second client with one extra argument and its own exact grant.
		extra := regackNSStartClient(t, "extra")
		extraGrant := grant
		extraGrant.Subject = regackNSSubject(t, extra.pid())
		regackNSWriteClientGrant(t, extraGrant)
		check("runner-argv-extra", extra, admission, nil)
		// Replay: an exact grant for a runner that has exited, presented by a
		// new runner process with the same argv, is refused.
		first := regackNSStartClient(t)
		firstGrant := grant
		firstGrant.Subject = regackNSSubject(t, first.pid())
		regackNSWriteClientGrant(t, firstGrant)
		check("replay-original-runner", first, admission, nil)
		first.stop()
		second := regackNSStartClient(t)
		check("replay-grant-new-runner", second, admission, nil)
		regackNSWriteClientGrant(t, grant)
		check("accepted-again", client, admission, nil)
		// The accepted connection keeps SO_PEERCRED after its process exits.
		// The subsequent native /proc read must retain its local cause.
		departing := regackNSStartClient(t)
		departingGrant := grant
		departingGrant.Subject = regackNSSubject(t, departing.pid())
		regackNSWriteClientGrant(t, departingGrant)
		require.Equal(t, "dialed", departing.do(t, "dial /tmp/synthetic-peer.sock"))
		departedConn, err := sock.AcceptUnix()
		require.NoError(t, err)
		departing.stop()
		departedErr := registrationPrivatePeer(departedConn, admission)
		require.ErrorIs(t, departedErr, os.ErrNotExist)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(departedErr))
		result.Cases["exited-after-connect"] = regackNSErr(departedErr)
		result.Order = append(result.Order, "exited-after-connect")
		require.NoError(t, departedConn.Close())
		regackNSWriteClientGrant(t, grant)
		regackNSEmit(result)
		return
	}
	var result regackNSPeerResult
	regackNSSpawn(t, "", &result)
	expected := map[string]string{}
	for _, name := range result.Order {
		expected[name] = "unavailable"
	}
	expected["accepted"], expected["accepted-again"], expected["replay-original-runner"] = "", "", ""
	require.Equal(t, []string{"accepted", "expected-context-differs", "context-disabled", "connection-closed", "connection-without-socket", "grant-absent",
		"grant-not-canonical", "grant-role", "grant-manifest", "grant-runtime", "grant-startup", "grant-command",
		"grant-release-mount", "subject-pid-one", "subject-pid-other", "subject-uid", "subject-gid", "subject-start-ticks-zero",
		"subject-start-ticks", "subject-mount-namespace", "subject-user-namespace", "runner-image-replaced", "runner-argv-extra",
		"replay-original-runner", "replay-grant-new-runner", "accepted-again", "exited-after-connect"}, result.Order)
	require.Equal(t, expected, result.Cases)
}

// regackNSSource is a synthetic source owner. Its authority always refuses,
// so a counted call proves a request passed every private parsing check.
type regackNSSource struct{ calls atomic.Int64 }

func (s *regackNSSource) authorizeMeta() error {
	s.calls.Add(1)
	return ErrRegistrationAckUnavailable
}

func (s *regackNSSource) readCurrent(context.Context, uint32, []byte, int) (nativeRegistrationAppliedSource, error) {
	return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
}

type regackNSRetention struct{ RegistrationAckRetentionSource }

func regackNSService(source *regackNSSource) *RegistrationAckWitnessService {
	return &RegistrationAckWitnessService{source: source, selection: &RegistrationAckSelection{}, host: &ConvergenceHost{}, retention: regackNSRetention{}}
}

type regackNSServeCase struct {
	Name     string
	Response string
	Calls    int64
}

type regackNSListenerResult struct {
	Start          map[string]string
	OccupiedIntact bool
	SocketMode     string
	Serve          []regackNSServeCase
	ActiveClosed   string
	SocketAfter    bool
	SecondClose    string
	ProducerCalls  int64
	ProducerSocket bool
	Canceled       regackNSCanceled
	ChmodRefused   regackNSChmod
}

type regackNSCanceled struct {
	Response     string
	LoopEnded    bool
	SocketOpen   bool
	Calls        int64
	SocketClosed bool
}

type regackNSChmod struct {
	Err      string
	Listener bool
	Socket   bool
	Probe    string
}

// regackNSDenyChmod installs a process-wide seccomp filter that refuses
// fchmodat/fchmodat2 with EPERM. It is irreversible, so it is the child's
// final step; it injects the socket permission failure the code handles.
func regackNSDenyChmod(t *testing.T) {
	t.Helper()
	const allow, deny = 0x7fff0000, unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 2, K: uint32(unix.SYS_FCHMODAT)},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: uint32(unix.SYS_FCHMODAT2)},
		{Code: unix.BPF_RET | unix.BPF_K, K: allow},
		{Code: unix.BPF_RET | unix.BPF_K, K: deny},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	require.Zero(t, errno)
}

func regackNSRequest(token, effect string, leg *uint32) string {
	raw, err := json.Marshal(struct {
		Token  string  `json:"token"`
		Effect string  `json:"effect"`
		Leg    *uint32 `json:"leg"`
	}{token, effect, leg})
	if err != nil {
		panic(err)
	}
	return string(raw) + "\n"
}

func regackNSServeRequests() []struct{ name, payload string } {
	leg := uint32(0)
	token := hex.EncodeToString([]byte("SYNTH-abcdef"))
	effect := regackNSSum([]byte("synthetic effect"))
	valid := regackNSRequest(token, effect, &leg)
	return []struct{ name, payload string }{
		{"not-json", "synthetic not json\n"},
		{"leg-absent", regackNSRequest(token, effect, nil)},
		{"unknown-field", strings.TrimSuffix(valid, "}\n") + `,"extra":1}` + "\n"},
		{"not-canonical-order", `{"effect":"` + effect + `","token":"` + token + `","leg":0}` + "\n"},
		{"token-not-hex", regackNSRequest("zz", effect, &leg)},
		{"effect-short", regackNSRequest(token, effect[:62], &leg)},
		{"oversize-line", strings.Repeat("a", 1100) + "\n"},
		{"no-newline", strings.TrimSuffix(valid, "\n")},
		{"valid", valid},
	}
}

func TestQualClaudeCovRegackNSPrivateListenerServe(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		_, client, _ := regackNSPrivateFixture(t)
		result := regackNSListenerResult{Start: map[string]string{}}
		source := &regackNSSource{}
		service := regackNSService(source)
		startCase := func(name string) {
			listener, err := service.StartPrivateRegistrationAckListener()
			if name == "socket-occupied" {
				require.ErrorIs(t, err, unix.EADDRINUSE)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			if name == "context-disabled" {
				// C19: no manifest record, no listener and no start error.
				require.NoError(t, err)
				require.Nil(t, listener)
			}
			state := regackNSErr(err)
			if listener != nil {
				state += "+listener"
				require.NoError(t, listener.Close())
			}
			result.Start[name] = state
		}
		// The fixed socket path is already taken by an unrelated file.
		require.NoError(t, os.WriteFile(registrationPrivateSocket, []byte("synthetic occupant"), 0o600))
		startCase("socket-occupied")
		raw, err := os.ReadFile(registrationPrivateSocket)
		result.OccupiedIntact = err == nil && string(raw) == "synthetic occupant"
		require.NoError(t, os.Remove(registrationPrivateSocket))
		require.NoError(t, os.Rename(regackNSStage+"/manifest.json", regackNSStage+"/manifest.json.hidden"))
		startCase("context-disabled")
		require.NoError(t, os.Rename(regackNSStage+"/manifest.json.hidden", regackNSStage+"/manifest.json"))
		regackNSRemountRelease(t, false)
		startCase("release-writable")
		regackNSRemountRelease(t, true)

		listener, err := service.StartPrivateRegistrationAckListener()
		require.NoError(t, err)
		require.NotNil(t, listener)
		info, err := os.Lstat(registrationPrivateSocket)
		require.NoError(t, err)
		result.SocketMode = info.Mode().String()
		for _, request := range regackNSServeRequests() {
			require.Equal(t, "dialed", client.do(t, "dial"))
			require.Equal(t, "sent", client.do(t, "send "+hex.EncodeToString([]byte(request.payload))))
			if !strings.HasSuffix(request.payload, "\n") {
				require.Equal(t, "closed-write", client.do(t, "closewrite"))
			}
			response := client.do(t, "read")
			require.Equal(t, "closed", client.do(t, "close"))
			result.Serve = append(result.Serve, regackNSServeCase{Name: request.name, Response: response, Calls: source.calls.Load()})
		}
		// A connection from this process is not the granted runner.
		self, err := net.DialUnix("unix", nil, &net.UnixAddr{Net: "unix", Name: registrationPrivateSocket})
		require.NoError(t, err)
		// Refusal closes the connection before reading the request. Depending on
		// scheduling, the write can succeed or observe that close.
		_, err = self.Write([]byte(regackNSServeRequests()[8].payload))
		if err != nil {
			require.True(t, errors.Is(err, unix.EPIPE) || errors.Is(err, unix.ECONNRESET), "unexpected write error: %v", err)
		}
		require.NoError(t, self.SetReadDeadline(time.Now().Add(30*time.Second)))
		var buf [1]byte
		n, readErr := self.Read(buf[:])
		state := "eof"
		if readErr == nil || n != 0 {
			state = "data"
		}
		result.Serve = append(result.Serve, regackNSServeCase{Name: "peer-not-granted", Response: "read " + state + " ", Calls: source.calls.Load()})
		_ = self.Close()
		// An admitted connection still waiting for its request is closed by
		// Close. Wait until the refused connection above is released, then
		// until the new one is the active connection, so Close never races a
		// connection still in the accept backlog.
		waitActive := func(want bool) {
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) {
				listener.mu.Lock()
				active := listener.active != nil
				listener.mu.Unlock()
				if active == want {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("listener active connection state did not become %v", want)
		}
		waitActive(false)
		require.Equal(t, "dialed", client.do(t, "dial"))
		waitActive(true)
		require.NoError(t, listener.Close())
		result.ActiveClosed = client.do(t, "read")
		require.Equal(t, "closed", client.do(t, "close"))
		_, err = os.Lstat(registrationPrivateSocket)
		result.SocketAfter = err == nil
		result.SecondClose = regackNSErr(listener.Close())

		// The window Close opens between cancellation and listener closure:
		// a connection accepted after cancellation is closed unserved.
		canceled, err := service.StartPrivateRegistrationAckListener()
		require.NoError(t, err)
		canceled.cancel()
		require.Equal(t, "dialed", client.do(t, "dial"))
		result.Canceled.Response = client.do(t, "read")
		require.Equal(t, "closed", client.do(t, "close"))
		select {
		case <-canceled.closed:
			result.Canceled.LoopEnded = true
		case <-time.After(30 * time.Second):
		}
		_, err = os.Lstat(registrationPrivateSocket)
		result.Canceled.SocketOpen = err == nil
		result.Canceled.Calls = source.calls.Load()
		require.NoError(t, canceled.Close())
		_, err = os.Lstat(registrationPrivateSocket)
		result.Canceled.SocketClosed = os.IsNotExist(err)

		// Cold start with the native producer bound reconstructs once.
		producerSource := &regackNSSource{}
		producer := regackNSService(producerSource)
		require.NoError(t, producer.BindNativeRegistrationRetention(1))
		owner, err := producer.StartPrivateRegistrationAckListener()
		require.NoError(t, err)
		require.NotNil(t, owner)
		deadline := time.Now().Add(30 * time.Second)
		for producerSource.calls.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		require.NoError(t, owner.Close())
		result.ProducerCalls = producerSource.calls.Load()
		_, err = os.Lstat(registrationPrivateSocket)
		result.ProducerSocket = err == nil

		regackNSDenyChmod(t)
		result.ChmodRefused.Probe = regackNSErr(os.Chmod(regackNSOther, 0o700))
		refused, err := service.StartPrivateRegistrationAckListener()
		require.ErrorIs(t, err, unix.EPERM)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		result.ChmodRefused.Err = regackNSErr(err)
		result.ChmodRefused.Listener = refused != nil
		_, err = os.Lstat(registrationPrivateSocket)
		result.ChmodRefused.Socket = err == nil
		regackNSEmit(result)
		return
	}
	var result regackNSListenerResult
	regackNSSpawn(t, "", &result)
	require.Equal(t, map[string]string{"socket-occupied": "unavailable", "context-disabled": "", "release-writable": "unavailable"}, result.Start)
	require.True(t, result.OccupiedIntact)
	require.Equal(t, "Srw-------", result.SocketMode)
	var expected []regackNSServeCase
	for _, request := range regackNSServeRequests() {
		calls := int64(0)
		if request.name == "valid" {
			calls = 1
		}
		response := "read eof "
		if request.name == "oversize-line" {
			// The refusal closes with the line's unread tail still queued,
			// so the kernel resets the stream; no response byte is written.
			response = "read error "
		}
		expected = append(expected, regackNSServeCase{Name: request.name, Response: response, Calls: calls})
	}
	expected = append(expected, regackNSServeCase{Name: "peer-not-granted", Response: "read eof ", Calls: 1})
	require.Equal(t, expected, result.Serve)
	require.Equal(t, "read eof ", result.ActiveClosed)
	require.False(t, result.SocketAfter)
	require.Empty(t, result.SecondClose)
	require.Equal(t, int64(1), result.ProducerCalls)
	require.False(t, result.ProducerSocket)
	require.Equal(t, regackNSCanceled{Response: "read eof ", LoopEnded: true, SocketOpen: true, Calls: 1, SocketClosed: true}, result.Canceled)
	// The injected permission refusal leaves neither a listener nor a socket.
	require.Equal(t, regackNSChmod{Err: "unavailable", Probe: "other: chmod " + regackNSOther + ": operation not permitted"}, result.ChmodRefused)
}
