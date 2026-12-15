package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// SYNTHETIC-TEST: this exercises only construction. The test history has no
// authentic provenance and cannot make a root transition admissible.
func TestQualX39SP223RootOwnerRequiresAuthenticatedSelectedSource(t *testing.T) {
	f := qualRequalNew(t, 0, "OPEN")
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRoot, f.owner.gate, 3)
	require.NoError(t, err)
	boundary := f.owner.current.boundary
	codec := f.owner.gate.codec
	wrong := &RootNativeWriter{codec: codec, boundary: boundary,
		source: &RootCanonicalAckSource{selected: &x54TestOnlyRootSource{}}}
	require.ErrorIs(t, owner.BindAuthenticatedRootWriter(wrong), ErrNativeConvergenceFamilyUnavailable)
	require.Nil(t, owner.root)

	selected, err := NewRootNativeAuthenticatedSource(&holderPriorReader{codec: codec},
		&HeaderTimeContext{}, &x54P7TestOnlyRootHistory{})
	require.NoError(t, err)
	writer := &RootNativeWriter{codec: codec, boundary: boundary,
		source: &RootCanonicalAckSource{selected: selected}}
	require.NoError(t, owner.BindAuthenticatedRootWriter(writer))
	require.Same(t, writer, owner.root)
	require.ErrorIs(t, owner.BindAuthenticatedRootWriter(writer), ErrNativeConvergenceFamilyUnavailable)
	foreign, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	require.ErrorIs(t, foreign.BindAuthenticatedRootWriter(writer), ErrNativeConvergenceFamilyUnavailable)
}
