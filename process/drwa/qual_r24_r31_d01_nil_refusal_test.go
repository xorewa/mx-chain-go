package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A missing time source must be refused as an ordinary constructor error,
// not by a nil-pointer panic. No enrollment or currentization is exercised.
func TestQualR24R31D01MissingTimeRefusesWithoutPanic(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	clock, _ := qualHeaderTimeOwnerAndFlags(t)
	time := qualClockSource(clock, store)
	domain := sp226Hash([]byte("labelled synthetic constructor-only refusal"))
	bounds := authorityBodyBounds{4096, 2048, 64, 10}
	source := &qualD01AssessmentMaterial{err: errD01Enrollment}
	current := &qualD01CanonicalRefusal{}

	owner, err := newD01EnrollmentAssessmentOwner(gate, time, domain, bounds, source, current)
	require.NoError(t, err)
	require.NotNil(t, owner)

	before, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	require.NotPanics(t, func() {
		owner, err = newD01EnrollmentAssessmentOwner(gate, nil, domain, bounds, source, current)
	}, "missing time source must return a clean refusal")
	require.ErrorIs(t, err, errD01Enrollment)
	require.Nil(t, owner)
	require.Zero(t, current.calls)

	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, store.JournalLen())
}
