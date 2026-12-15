package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// An uninstalled native finality class must continue to read the established
// replica record. This is the positive readback and missing-record observation
// for the currently selected, unfunded D01 mapping.
func TestX56D01UninstalledClassReplicaReadbackSYNTHETIC(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	root, journal := qualSP224State(t, w.store)
	key := w.producer.enrollmentKey(request.Scope)
	_, want, err := w.gate.replica(key)
	require.NoError(t, err)
	require.NotEmpty(t, want)
	got, err := s.reader.readD01Record(key)
	require.NoError(t, err)
	require.Equal(t, want, got)

	missing := w.producer.enrollmentKey([]byte("SYNTHETIC absent scope"))
	require.False(t, bytes.Equal(key, missing))
	got, err = s.reader.readD01Record(missing)
	require.NoError(t, err)
	require.Empty(t, got)
	_, _, err = w.producer.readEnrollment([]byte("SYNTHETIC absent scope"))
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	after, entries := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, entries)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// A retained enrollment's exact digest width is checked before the canonical
// transition interface is called. Both missing and extended digests refuse.
func TestX56D01RetainedEnrollmentDigestWidthSYNTHETIC(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	for _, tc := range []struct {
		name string
		hash []byte
	}{
		{name: "missing", hash: nil},
		{name: "extended", hash: append(bytes.Clone(request.EnrollmentHash), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := request
			bad.EnrollmentHash = tc.hash
			require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, bad), errD01Enrollment)
			require.Zero(t, w.current.calls, "no canonical credit for a malformed digest")
			after, entries := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, entries)
		})
	}
}
