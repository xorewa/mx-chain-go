//go:build linux

package drwa

// C19 (external localnet setup rerun, staged d3b60a97d6e9): all four observers stopped
// about 20 s after genesis with "DRWA registration ACK observation:
// node-local fault ... registration source record / current registration
// ACK selection unavailable / no such file or directory". The sealed
// operator (launch_startup_view.py) publishes manifest.json in the release
// view only for a package with a private lifecycle client; an ordinary or
// readiness package has none. It publishes each <role>.json grant only after
// the role's process exists ("a missing file is retried"). An absent
// published admission record is therefore not this node's record fault: it
// is a refusal (no admission), never a node-local stop. The same holds for a
// peer role whose granted process has exited. These cases run on the real
// release-view reads inside the private user+mount namespace harness.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type c19TerminalStopper struct {
	RegistrationAckSourceRetention
	stops []error
}

func (s *c19TerminalStopper) StopOnRegistrationAckFault(err error) { s.stops = append(s.stops, err) }

type c19Case struct {
	Name   string
	Err    string
	Class  vm.DRWAErrorClass
	Absent bool
}

func c19Classify(name string, err error) c19Case {
	return c19Case{Name: name, Err: regackNSErr(err), Class: vm.ClassOfDRWAError(err), Absent: errors.Is(err, os.ErrNotExist)}
}

type c19Result struct {
	Cases          []c19Case
	ContextEnabled bool
	ContextErr     string
	Listener       bool
	ListenerErr    string
	Action         registrationAckTerminalAction
	Stops          int
}

// The real observer runs of the external localnet setup failure: the owning shard
// observer's terminal observation and the metachain observer's private
// listener start, on a release view without the lifecycle manifest record.
func TestC19RegackNSOrdinaryPackageObserversDoNotStop(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		owning := &registrationLocalSource{database: f.databases[1]}
		meta := &registrationLocalSource{database: f.databases[3]}
		var got c19Result
		// Control: the accepted release authorizes both owners.
		got.Cases = append(got.Cases, c19Classify("accepted-owning", owning.authorizeOwningShard(1)))
		got.Cases = append(got.Cases, c19Classify("accepted-meta", meta.authorizeMeta()))

		// Ordinary/readiness package: the operator publishes no manifest.json.
		require.NoError(t, os.Remove(filepath.Join(regackNSStage, "manifest.json")))
		_, err := os.Lstat(filepath.Join(registrationSourceRelease, "manifest.json"))
		require.True(t, os.IsNotExist(err))
		got.Cases = append(got.Cases, c19Classify("ordinary-owning", owning.authorizeOwningShard(1)))
		got.Cases = append(got.Cases, c19Classify("ordinary-meta", meta.authorizeMeta()))
		_, enabled, err := registrationPrivateContextRead()
		got.ContextEnabled, got.ContextErr = enabled, regackNSErr(err)
		listener, err := (&RegistrationAckWitnessService{}).StartPrivateRegistrationAckListener()
		got.Listener, got.ListenerErr = listener != nil, regackNSErr(err)
		if listener != nil {
			require.NoError(t, listener.Close())
		}
		// The owning shard observer's wake, composed exactly as
		// RegistrationAckShardTerminalObserver.run composes it.
		stopper := &c19TerminalStopper{}
		c := &registrationAckShardApplication{retention: stopper, local: owning,
			authorize: func() error { return owning.authorizeOwningShard(1) }}
		ctx := context.Background()
		outcome := registrationAckWorseOutcome(c.reconcileCurrentApplicationSettlement(ctx), c.reconcileTerminal(ctx))
		got.Cases = append(got.Cases, c19Classify("ordinary-terminal-outcome", outcome))
		got.Action = c.applyTerminalOutcome(outcome)
		got.Stops = len(stopper.stops)

		// A peer role whose grant the operator has not yet published.
		f.install(nil, nil)
		require.NoError(t, os.Remove(filepath.Join(regackNSStage, "observer3.json")))
		_, err = owning.authorizeRole(core.MetachainShardId, false)
		got.Cases = append(got.Cases, c19Classify("peer-grant-unpublished", err))

		// A peer role whose granted process has exited.
		gone := exec.Command("/bin/true")
		require.NoError(t, gone.Run())
		pid := gone.ProcessState.Pid()
		f.install(nil, func(name string, g *registrationLocalGrant) {
			if name == "observer3" {
				g.Subject.PID = pid
			}
		})
		_, err = os.Stat(fmt.Sprintf("/proc/%d", pid))
		require.True(t, os.IsNotExist(err), "exited peer pid %d was reused", pid)
		_, err = owning.authorizeRole(core.MetachainShardId, false)
		got.Cases = append(got.Cases, c19Classify("peer-process-exited", err))

		// This node's own role grant absent stays a refusal as well; its
		// own process record is always present, so the self check is
		// unchanged (TestY11RegistrationLocalReadFaultClass).
		f.install(nil, nil)
		require.NoError(t, os.Remove(filepath.Join(regackNSStage, "observer1.json")))
		got.Cases = append(got.Cases, c19Classify("own-grant-unpublished", owning.authorizeOwningShard(1)))

		// operator.json is written before any node starts and the original
		// start requires it: its absence stays this node's fault.
		f.install(nil, nil)
		require.NoError(t, os.Remove(filepath.Join(regackNSStage, "operator.json")))
		got.Cases = append(got.Cases, c19Classify("operator-record-absent", owning.authorizeOwningShard(1)))
		f.install(nil, nil)
		got.Cases = append(got.Cases, c19Classify("accepted-again", owning.authorizeOwningShard(1)))
		regackNSEmit(got)
		return
	}
	var got c19Result
	regackNSSpawn(t, "./node", &got)
	refused := func(name string) c19Case { return c19Case{Name: name, Err: "unavailable", Class: vm.DRWADeterministic} }
	assert.Equal(t, []c19Case{
		{Name: "accepted-owning", Class: vm.DRWADeterministic},
		{Name: "accepted-meta", Class: vm.DRWADeterministic},
		refused("ordinary-owning"),
		refused("ordinary-meta"),
		refused("ordinary-terminal-outcome"),
		refused("peer-grant-unpublished"),
		refused("peer-process-exited"),
		refused("own-grant-unpublished"),
		{Name: "operator-record-absent", Err: "unavailable", Class: vm.DRWANodeLocal, Absent: true},
		{Name: "accepted-again", Class: vm.DRWADeterministic},
	}, got.Cases)
	// The private service is not installed in an ordinary package and the
	// metachain observer starts without an error.
	assert.False(t, got.ContextEnabled)
	assert.Empty(t, got.ContextErr)
	assert.False(t, got.Listener)
	assert.Empty(t, got.ListenerErr)
	// The owning shard observer refuses and keeps running.
	assert.Equal(t, registrationAckTerminalRefused, got.Action)
	assert.Zero(t, got.Stops)
}
