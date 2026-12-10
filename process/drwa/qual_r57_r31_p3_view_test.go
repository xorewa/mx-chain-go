package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// The shape predicate is read independently of any native authorization or
// supplier. Exact fixture equality must not be obscured by a later refusal.
func TestQualR57R31P3BoundViewCoordinates(t *testing.T) {
	w := claudeF09P3NewWorld(t, nil, nil)
	body, _ := claudeF09P3Action(w, 20)
	b := &nativeInitialSupplyBoundAction{
		owner: &nativeInitialSupplyActionPolicy{ingress: w.ingress},
		body:  body,
	}
	require.True(t, b.matchesView(w.view()))
	for _, tc := range []struct {
		name   string
		change func(*lifecycleReadView)
	}{
		{"activation", func(v *lifecycleReadView) { v.activation = "BootstrapDeny" }},
		{"CEB hash", func(v *lifecycleReadView) { v.cebHash = bytes.Clone(v.cebHash); v.cebHash[0] ^= 1 }},
		{"CEB epoch", func(v *lifecycleReadView) { v.cebEpoch++ }},
		{"origin", func(v *lifecycleReadView) { v.supplyOrigin = bytes.Clone(v.supplyOrigin); v.supplyOrigin[0] ^= 1 }},
		{"family", func(v *lifecycleReadView) { v.tokenType++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := w.view()
			tc.change(&view)
			require.False(t, b.matchesView(view))
			require.True(t, b.matchesView(w.view()))
		})
	}
}

func TestQualR57R31P3AbsentCapRepresentation(t *testing.T) {
	// No cap bytes are a distinct representation, not a substitute for a
	// selected finite cap. This pure codec check does not apply supply.
	got, err := matchInitialSupplyCap(nil, nativeInitialSupplyActionSelected{}, 32)
	require.NoError(t, err)
	require.Nil(t, got)
	got, err = matchInitialSupplyCap(nil, nativeInitialSupplyActionSelected{capped: true}, 32)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, got)
}
