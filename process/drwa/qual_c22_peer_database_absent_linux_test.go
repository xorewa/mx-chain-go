//go:build linux

package drwa

// C22 round 2, C21 finding L-2: in authorizeRegistrationRoleRead the role's
// database directory is opened before the role's process is checked. For a
// peer role (self=false) a removed database directory is the peer's state,
// not this node's: a refusal, like a peer whose process has gone. This
// node's own database directory keeps its node-local class.

import (
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestC22RegackNSPeerDatabaseAbsentIsRefusal(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		owning := &registrationLocalSource{database: f.databases[1]}
		var got []c19Case
		_, err := owning.authorizeRole(core.MetachainShardId, false)
		got = append(got, c19Classify("accepted-peer", err))
		// The metachain observer's database directory is removed while its
		// grant is still published.
		require.NoError(t, os.RemoveAll(f.databases[3]))
		_, err = owning.authorizeRole(core.MetachainShardId, false)
		got = append(got, c19Classify("peer-database-absent", err))
		require.NoError(t, os.MkdirAll(f.databases[3], 0o755))
		f.install(nil, nil)
		_, err = owning.authorizeRole(core.MetachainShardId, false)
		got = append(got, c19Classify("accepted-peer-again", err))
		// This node's own database directory absent stays this node's fault.
		require.NoError(t, os.RemoveAll(f.databases[1]))
		got = append(got, c19Classify("own-database-absent", owning.authorizeOwningShard(1)))
		require.NoError(t, os.MkdirAll(f.databases[1], 0o755))
		f.install(nil, nil)
		got = append(got, c19Classify("accepted-own-again", owning.authorizeOwningShard(1)))
		regackNSEmit(got)
		return
	}
	var got []c19Case
	regackNSSpawn(t, "./node", &got)
	assert.Equal(t, []c19Case{
		{Name: "accepted-peer", Class: vm.DRWADeterministic},
		{Name: "peer-database-absent", Err: "unavailable", Class: vm.DRWADeterministic, Absent: true},
		{Name: "accepted-peer-again", Class: vm.DRWADeterministic},
		{Name: "own-database-absent", Err: "unavailable", Class: vm.DRWANodeLocal, Absent: true},
		{Name: "accepted-own-again", Class: vm.DRWADeterministic},
	}, got)
}
