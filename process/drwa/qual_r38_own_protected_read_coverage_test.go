package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// The class owner is the labelled synthetic SP2-28 fixture. These are
// read-only observations of the host; no certificate or action is submitted.
func TestQualR38OwnProtectedReadCoverage(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	h := w.g.host.(*protectedAdmissionHost)
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	t.Run("ordinary class resource owner unavailable", func(t *testing.T) {
		envelope, digest, id := w.identity(w.proposal(sp228Ordinary, sp228Token, []byte("synthetic ordinary class body")))
		minimum, maximum, protected, err := h.proposal(id, digest, envelope, 0, nil)
		require.NoError(t, err)
		require.Equal(t, HeaderMilliseconds(5), minimum)
		require.Equal(t, HeaderMilliseconds(20), maximum)
		require.False(t, protected)

		unavailable := errors.New("synthetic class owner unavailable")
		w.owner.proposalErr = unavailable
		defer func() { w.owner.proposalErr = nil }()
		minimum, maximum, protected, err = h.proposal(id, digest, envelope, 0, nil)
		require.ErrorIs(t, err, unavailable)
		require.Zero(t, minimum)
		require.Zero(t, maximum)
		require.False(t, protected)
	})
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"no target list", qualRecordFrame(nil, []byte("synthetic successor body"))},
		{"empty target name", qualRecordFrame(qualRecordFrame([]byte{}), []byte("synthetic successor body"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envelope, _, _ := w.identity(w.proposal(sp228Recovery, sp228Token, tc.body))
			decoded, recovery, err := h.recovery(envelope)
			require.ErrorIs(t, err, errGovernedActionRecord)
			require.True(t, recovery)
			require.Equal(t, protectedRecoveryBody{}, decoded)
		})
	}
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.store.JournalLen())
}
