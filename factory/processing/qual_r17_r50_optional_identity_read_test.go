package processing

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The optional identity configuration remains absent for an ordinary node.
// Passive readback of an unowned handle has no identity to display. Neither
// assertion starts the identity owner or installs an appointment.
func TestQualR17R50OrdinaryOptionalIdentityObservation(t *testing.T) {
	require.Nil(t, cloneDRWAIdentityConfig(nil))
	unconfigured := &processComponentsFactory{}
	got, err := unconfigured.readConfiguredDRWAIdentity()
	require.NoError(t, err)
	require.Nil(t, got)

	var absent *drwaIdentityUnit
	require.Nil(t, absent.Domain())
	unowned := &drwaIdentityUnit{}
	require.Nil(t, unowned.Domain())
}
