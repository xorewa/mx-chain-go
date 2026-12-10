package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Read-only configuration lookup; no operation, protected state, or native
// authority is constructed. Current admitted profiles do not contain P1 bounds.
func TestQualR50P1PositionBoundsUnavailableFromActiveProfile(t *testing.T) {
	var none *ActiveProfileParams
	got, err := none.P1PositionBounds()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	require.Zero(t, got)
	input := qualR50ProfileInput(t, []byte(`{"params":{"min_timelock":{"TEST":5}}}`))
	pin := &qualR50ActiveProfilePin{pin: input.Minimum.ProfileDigest}
	p, err := NewActiveProfileParams(input.Minimum, input.ProfileParams, pin)
	require.NoError(t, err)
	got, err = p.P1PositionBounds()
	require.ErrorIs(t, err, config.ErrDRWAPositionBoundsUnavailable)
	require.Zero(t, got)
	pin.pin = [32]byte{}
	got, err = p.P1PositionBounds()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	require.Zero(t, got)
}
