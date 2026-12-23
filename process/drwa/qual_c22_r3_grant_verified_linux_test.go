//go:build linux

package drwa

// C22 round 3, Y21 Codex audit M-1 (AUDIT_485ed34fd13d.md): the restarted-
// process gate took a published grant that named another process as proof
// that this role had restarted, after checking only its role, database path
// and subject. A malformed grant (another chain, deployment identity,
// startup record or release mount) then skipped the binding, its source
// shard reader and its pruning hold. Only a grant that every authorization
// check accepts and whose subject started before this process skips the
// binding; any other grant keeps it (fail closed), and its authorization
// refuses the commit as before.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestY21C22MalformedGrantDoesNotBypassRetention is Y21's audit probe
// (y21_audit_malformed_grant_test.go.txt), formatted, unchanged otherwise.
func TestY21C22MalformedGrantDoesNotBypassRetention(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		_, _, legs := dep2Round29RegistrationLegs(t)
		f := regackNSNewRoleFixture(t)
		production := func(s *RegistrationAckShardSelection) error {
			return s.BindNativeApplicationRetention(f.databases[0])
		}
		got := []c22Node{c22Execute(t, "control", legs[0], production)}
		mutate := []struct {
			name  string
			apply func(*registrationLocalGrant)
		}{
			{"wrong-chain", func(g *registrationLocalGrant) { g.ChainID = "other" }},
			{"wrong-identity", func(g *registrationLocalGrant) { g.Identity = "other" }},
			{"wrong-startup", func(g *registrationLocalGrant) { g.Startup = "other" }},
			{"wrong-release-mount", func(g *registrationLocalGrant) { g.ReleaseMount++ }},
		}
		for _, tc := range mutate {
			f.install(nil, func(name string, g *registrationLocalGrant) {
				if name == "observer0" {
					tc.apply(g)
					g.Subject.PID = os.Getpid() + 1
				}
			})
			got = append(got, c22Execute(t, tc.name, legs[0], production))
		}
		regackNSEmit(got)
		return
	}
	var got []c22Node
	regackNSSpawn(t, "./node", &got)
	require.Len(t, got, 5)
	assert.True(t, got[0].Bound)
	assert.True(t, got[0].Committed)
	for _, item := range got[1:] {
		assert.True(t, item.Bound, item.Name+": malformed grant must not skip retention")
		assert.False(t, item.Committed, item.Name+": malformed grant must refuse commit")
	}
}

// TestC22RegackNSGrantElsewhereRequiresVerifiedEarlierGrant: each case is a
// grant naming an exited process that started before this one (the
// restarted-observer shape), with one field wrong. Only the fully valid one
// skips the binding.
func TestC22RegackNSGrantElsewhereRequiresVerifiedEarlierGrant(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		_, _, legs := dep2Round29RegistrationLegs(t)
		f := regackNSNewRoleFixture(t)
		production := func(s *RegistrationAckShardSelection) error { return s.BindNativeApplicationRetention(f.databases[0]) }
		gone := exec.Command("/bin/true")
		require.NoError(t, gone.Run())
		cases := []struct {
			name  string
			apply func(*registrationLocalGrant)
		}{
			{"verified-earlier", func(*registrationLocalGrant) {}},
			{"wrong-chain", func(g *registrationLocalGrant) { g.ChainID = "other" }},
			{"wrong-identity", func(g *registrationLocalGrant) { g.Identity = g.Startup }},
			{"wrong-startup", func(g *registrationLocalGrant) { g.Startup = g.Identity }},
			{"wrong-release-mount", func(g *registrationLocalGrant) { g.ReleaseMount++ }},
			{"wrong-role", func(g *registrationLocalGrant) { g.Role = "observer1" }},
			{"wrong-backing-path", func(g *registrationLocalGrant) { g.BackingPath = f.databases[1] }},
			{"wrong-backing-mount", func(g *registrationLocalGrant) { g.BackingMount++ }},
			{"wrong-device", func(g *registrationLocalGrant) { g.Device++ }},
			{"wrong-inode", func(g *registrationLocalGrant) { g.Inode++ }},
			{"wrong-uid", func(g *registrationLocalGrant) { g.Subject.UID++ }},
			{"wrong-gid", func(g *registrationLocalGrant) { g.Subject.GID++ }},
			{"init-pid", func(g *registrationLocalGrant) { g.Subject.PID = 1 }},
			{"zero-ticks", func(g *registrationLocalGrant) { g.Subject.StartTicks = 0 }},
			// The same start as this process, or a later one, is not an
			// earlier process.
			{"same-start", func(g *registrationLocalGrant) { g.Subject.StartTicks++ }},
			{"later-start", func(g *registrationLocalGrant) { g.Subject.StartTicks += 2 }},
		}
		got := []c22Node{c22Execute(t, "validator", legs[0], nil)}
		for _, tc := range cases {
			f.install(nil, func(name string, g *registrationLocalGrant) {
				if name == "observer0" {
					g.Subject.PID = gone.ProcessState.Pid()
					g.Subject.StartTicks--
					tc.apply(g)
				}
			})
			got = append(got, c22Execute(t, tc.name, legs[0], production))
		}
		// A grant whose bytes are not its canonical encoding.
		f.install(nil, func(name string, g *registrationLocalGrant) {
			if name == "observer0" {
				g.Subject.PID = gone.ProcessState.Pid()
				g.Subject.StartTicks--
			}
		})
		compact, err := json.Marshal(f.grants["observer0"])
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(regackNSStage, "observer0.json"), append(compact, '\n'), 0o644))
		got = append(got, c22Execute(t, "non-canonical", legs[0], production))
		// A verified earlier grant of this shard's role, bound for a
		// database that is not that role's.
		f.install(nil, func(name string, g *registrationLocalGrant) {
			if name == "observer0" {
				g.Subject.PID = gone.ProcessState.Pid()
				g.Subject.StartTicks--
			}
		})
		got = append(got, c22Execute(t, "other-database", legs[0], func(s *RegistrationAckShardSelection) error {
			return s.BindNativeApplicationRetention(f.databases[1])
		}))
		f.install(nil, nil)
		regackNSEmit(got)
		return
	}
	var got []c22Node
	regackNSSpawn(t, "./node", &got)
	require.Len(t, got, 19)
	validator := got[0]
	require.True(t, validator.Committed)
	require.NotEmpty(t, validator.Root)
	assert.Equal(t, c22Node{Name: "verified-earlier", BindErr: "unavailable", Unpublished: true, PrepareClass: vm.DRWADeterministic,
		Committed: true, Root: validator.Root}, got[1])
	for _, kept := range got[2:] {
		assert.Equal(t, c22Node{Name: kept.Name, Bound: true, Observed: 1, PrepareErr: "unavailable", PrepareClass: vm.DRWADeterministic,
			Terminal: true}, kept, kept.Name)
	}
}
