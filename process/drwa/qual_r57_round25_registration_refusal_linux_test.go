//go:build linux

package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// No process identity, grant, sealed release or native role is supplied.
// Missing authority must not identify a live registration source.
func TestQualR57Round25RegistrationLiveSourceRequiresAuthority(t *testing.T) {
	for _, self := range []bool{false, true} {
		path, err := registrationSourceLive(registrationLocalGrant{}, registrationSourceRole{}, t.TempDir(), 0, self)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.Empty(t, path)
	}
}

// A shard observer is not the metachain self-owner, and the metachain is
// never an owning shard for a registration application. These are local
// shape refusals before any installed release or process is inspected.
func TestQualR57Round25RegistrationRoleScope(t *testing.T) {
	source := &registrationLocalSource{database: t.TempDir()}
	for shard := uint32(0); shard < 3; shard++ {
		role, err := source.authorizeRole(shard, true)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.Zero(t, role)
	}
	for _, shard := range []uint32{3, core.MetachainShardId} {
		require.ErrorIs(t, source.authorizeOwningShard(shard), ErrRegistrationAckUnavailable)
	}
}
