package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The original prelude owner is mandatory even when the rest of the
// caller is ordinary. Missing dependencies report refusal, not admission.
func TestQualR24SP281CHolderPreludeUnavailable(t *testing.T) {
	var absent *nativeDirectHolderHost
	require.ErrorIs(t, absent.NativePrelude(nil, nil, nil), errDirectHolderRoute)
	require.ErrorIs(t, (&nativeDirectHolderHost{}).NativePrelude(nil, nil, nil), errDirectHolderRoute)
}

// A registered class by itself does not establish an enrollment owner.
// Check an actual freshly constructed writer before its owner is installed.
func TestQualR24SP281CUnboundHolderEnrollment(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Marshaller: gate.codec.marshaller, Hasher: gate.codec.hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: holderSyntheticRecordBytes,
		Dependencies: gate, Setup: &SetupShard{},
	})
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	root, journal := qualSP224State(t, store)
	require.ErrorIs(t, a.verifyCurrentHolderEnrollment(nil, writer.decision, HolderAppliedPlaneBinding{}, nil, nil), ErrHolderDecisionAdmission)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
