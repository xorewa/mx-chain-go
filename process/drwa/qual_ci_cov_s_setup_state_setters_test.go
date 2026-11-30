package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Contract section 6 (Claude A's round-4b list): SetupOperations'
// SetSupplyStateVerifier 3/4 and SetPositionTrackingVerifier 3/4
// (process/drwa/setupOperations.go L96-113). Each refuses no source, a nil
// source in an interface and a second source (L97-99, L108-110), and keeps
// the first: the open reads the source it was given first.
func TestQualCICovTheOpensStateSourcesAreGivenOnceAndNeverNil(t *testing.T) {
	o := sp238SOpsNew(t)
	require.ErrorIs(t, o.ops.SetSupplyStateVerifier(nil), ErrSetupTransition, "no supply source")
	var noSupply *sp238SSupply
	require.ErrorIs(t, o.ops.SetSupplyStateVerifier(noSupply), ErrSetupTransition, "a nil supply source in an interface")
	first := &sp238SSupply{}
	require.NoError(t, o.ops.SetSupplyStateVerifier(first))
	require.ErrorIs(t, o.ops.SetSupplyStateVerifier(&sp238SSupply{}), ErrSetupTransition, "a second supply source")
	require.Same(t, first, o.ops.supply, "the first supply source stays")

	require.ErrorIs(t, o.ops.SetPositionTrackingVerifier(nil), ErrSetupTransition, "no position source")
	var noPositions *sp238SPositions
	require.ErrorIs(t, o.ops.SetPositionTrackingVerifier(noPositions), ErrSetupTransition, "a nil position source in an interface")
	positions := &sp238SPositions{}
	require.NoError(t, o.ops.SetPositionTrackingVerifier(positions))
	require.ErrorIs(t, o.ops.SetPositionTrackingVerifier(&sp238SPositions{}), ErrSetupTransition, "a second position source")
	require.Same(t, positions, o.ops.positions, "the first position source stays")
}
