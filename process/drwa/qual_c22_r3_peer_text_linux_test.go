//go:build linux

package drwa

// C22 round 3, C21 Claude audit (AUDIT_485ed34fd13d.md) L-A, L-B, L-C.
//   - L-A: a peer refusal kept the peer's text (a redirect Location) in its
//     error text, and the classifier matches substrings of that text
//     (vm.ClassOfDRWAError: core.IsClosingError, core.IsGetNodeFromDBError),
//     so a peer could make its own refusal node-local and stop this node.
//   - L-C: each exchange of readCurrentRole keeps a peer transport cause.
//   - L-B (N17): an unreadable or unparsable start time of this process is
//     no proof that the grant names an earlier process.

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type c22PeerCase struct {
	Name     string
	Class    vm.DRWAErrorClass
	Refusal  bool
	URLError bool
	// CauseClass is the class the peer's own *url.Error would get if its
	// text reached the classifier.
	CauseClass vm.DRWAErrorClass
	// PeerText: the peer's text appears in the error text.
	PeerText bool
	// Site is the first path segment of the dropped request.
	Site string
}

func c22ClassifyPeer(name string, err error, text string) c22PeerCase {
	c := c22PeerCase{Name: name, Class: vm.ClassOfDRWAError(err), Refusal: errors.Is(err, ErrRegistrationAckUnavailable)}
	var u *url.Error
	if errors.As(err, &u) {
		c.URLError, c.CauseClass = true, vm.ClassOfDRWAError(u)
	}
	c.PeerText = text != "" && err != nil && strings.Contains(err.Error(), text)
	return c
}

// TestC22RegackNSPeerRedirectTextNeverSelectsClass: a real loopback peer
// answers with a redirect whose Location carries each text the classifier
// matches. The direct and the retained terminal read refuse
// deterministically; the *url.Error stays in the chain and its own text
// would be node-local, but no peer text reaches the error text.
func TestC22RegackNSPeerRedirectTextNeverSelectsClass(t *testing.T) {
	texts := []string{"plain-redirect", "DB is closed", "context closing", "getNodeFromDB error"}
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		owning := &registrationLocalSource{database: f.databases[1]}
		ref := regackNSHeldReference(1)
		ctx := context.Background()
		var got []c22PeerCase
		for _, text := range texts {
			rest := regackNSAcceptedREST(core.MetachainShardId)
			rest.Location = "/" + text
			f.observers[3].reset(rest)
			_, direct := owning.readCurrentRole(ctx, core.MetachainShardId, adminHistoryEntryKey(ref.Effect), 4096)
			got = append(got, c22ClassifyPeer("direct "+text, direct, text))
			f.observers[3].reset(rest)
			_, held := owning.readHeldTerminal(ctx, 1, ref, 4096)
			got = append(got, c22ClassifyPeer("held "+text, held, text))
		}
		regackNSEmit(got)
		return
	}
	var got []c22PeerCase
	regackNSSpawn(t, "./node", &got)
	var want []c22PeerCase
	for _, text := range texts {
		cause := vm.DRWANodeLocal
		if text == "plain-redirect" {
			cause = vm.DRWADeterministic
		}
		for _, read := range []string{"direct ", "held "} {
			want = append(want, c22PeerCase{Name: read + text, Class: vm.DRWADeterministic, Refusal: true, URLError: true, CauseClass: cause})
		}
	}
	assert.Equal(t, want, got)
}

// TestC22RegackNSEveryExchangeKeepsPeerCause: the peer drops the connection
// of each of readCurrentRole's six exchanges in turn (status, final value,
// block, proof, final value again, status again). Each is a deterministic
// refusal that keeps the *url.Error, on the direct and on the retained
// terminal read.
func TestC22RegackNSEveryExchangeKeepsPeerCause(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		owning := &registrationLocalSource{database: f.databases[1]}
		ref := regackNSHeldReference(1)
		ctx := context.Background()
		var got []c22PeerCase
		site := func(n int) string {
			seen := f.observers[3].seen()
			if len(seen) < n {
				return ""
			}
			return strings.SplitN(seen[n-1], "/", 3)[1]
		}
		for n := 1; n <= 6; n++ {
			rest := regackNSAcceptedREST(core.MetachainShardId)
			rest.DropRequest = n
			f.observers[3].reset(rest)
			_, direct := owning.readCurrentRole(ctx, core.MetachainShardId, adminHistoryEntryKey(ref.Effect), 4096)
			c := c22ClassifyPeer("direct", direct, "")
			c.Site = site(n)
			got = append(got, c)
			f.observers[3].reset(rest)
			_, held := owning.readHeldTerminal(ctx, 1, ref, 4096)
			c = c22ClassifyPeer("held", held, "")
			c.Site = site(n)
			got = append(got, c)
		}
		regackNSEmit(got)
		return
	}
	var got []c22PeerCase
	regackNSSpawn(t, "./node", &got)
	var want []c22PeerCase
	for _, site := range []string{"network", "address", "block", "proof", "address", "network"} {
		for _, read := range []string{"direct", "held"} {
			want = append(want, c22PeerCase{Name: read, Class: vm.DRWADeterministic, Refusal: true, URLError: true, Site: site})
		}
	}
	assert.Equal(t, want, got)
}

type c22OwnTicksCase struct {
	Name      string
	Elsewhere bool
	Hit       []string
	Err       string
}

// TestC22RegackNSGrantElsewhereNeedsOwnStartTime: with a verified grant
// naming an earlier exited process, the gate holds while this process's
// own start time is readable; when the read of /proc/self/stat fails, or
// returns a start time that does not parse (an out-of-range value), the
// gate is false and the binding stays. The read is changed only on one
// filtered thread (the C20 seccomp seam).
func TestC22RegackNSGrantElsewhereNeedsOwnStartTime(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		gone := exec.Command("/bin/true")
		require.NoError(t, gone.Run())
		f.install(nil, func(name string, g *registrationLocalGrant) {
			if name == "observer0" {
				g.Subject.PID = gone.ProcessState.Pid()
				g.Subject.StartTicks--
			}
		})
		local := &registrationLocalSource{database: f.databases[0]}
		got := []c22OwnTicksCase{{Name: "readable", Elsewhere: local.registrationGrantElsewhere(0)}}
		run := func(name string, substitute *os.File) {
			var elsewhere bool
			err, hit := c20OnFilteredThread(unix.SYS_OPENAT, c20Nth("/proc/self/stat", 1, substitute), func() error {
				elsewhere = local.registrationGrantElsewhere(0)
				return nil
			})
			got = append(got, c22OwnTicksCase{Name: name, Elsewhere: elsewhere, Hit: hit, Err: regackNSErr(err)})
		}
		run("unreadable", nil)
		// Field 22 of stat (the 20th after the command) out of range.
		path := filepath.Join(t.TempDir(), "stat")
		require.NoError(t, os.WriteFile(path, []byte("1 (node) S"+strings.Repeat(" 0", 18)+" 99999999999999999999999 0\n"), 0o644))
		overflow, err := os.Open(path)
		require.NoError(t, err)
		run("out-of-range", overflow)
		require.NoError(t, overflow.Close())
		got = append(got, c22OwnTicksCase{Name: "readable-again", Elsewhere: local.registrationGrantElsewhere(0)})
		regackNSEmit(got)
		return
	}
	var got []c22OwnTicksCase
	regackNSSpawn(t, "./node", &got)
	require.Equal(t, []c22OwnTicksCase{
		{Name: "readable", Elsewhere: true},
		{Name: "unreadable", Hit: []string{"/proc/self/stat"}},
		{Name: "out-of-range", Hit: []string{"/proc/self/stat"}},
		{Name: "readable-again", Elsewhere: true},
	}, got)
}
