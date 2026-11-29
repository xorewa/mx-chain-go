package core

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-38: the enforcement epoch the registration ingress takes as its enable
// epoch is the epoch half of the loaded configuration's joint predicate: no
// block of an earlier epoch is enabled, whatever its round.
func TestQualSP238EnforcementEpochIsTheEpochHalfOfEnabled(t *testing.T) {
	paths, overlay := qualDRWALoadedFiles(t)
	c, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true})
	require.NoError(t, err)
	epoch := c.EnforcementEpoch()
	require.Equal(t, c.enforcement, epoch)
	require.NotZero(t, epoch)
	require.False(t, c.Enabled(epoch-1, ^uint64(0)), "no block before the enforcement epoch")
	require.True(t, c.Enabled(^uint32(0), ^uint64(0)))
	require.Zero(t, (*DRWAConfigurationCandidate)(nil).EnforcementEpoch())
}
