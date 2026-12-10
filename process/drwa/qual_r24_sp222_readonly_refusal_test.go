package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The existing native reader must not turn missing evidence into a value
// or a proven absence. No fault injection, substitute proof or protected
// mutation is involved; the control uses the same local component fixture.
func TestQualR24SP222CanonicalAccountReadAvailability(t *testing.T) {
	t.Run("present item", func(t *testing.T) {
		f := newCanonicalTestFixture(t, 1, 0)
		origin := f.items[0].candidate.origin
		read := func(w canonicalResultWitness) ([]byte, error) {
			return f.reader.read(f.bHash, f.consumer, f.producer, origin, f.originKey, w, f.limit-f.budget)
		}
		root, journal := qualSP224State(t, f.s)
		value, err := read(f.w)
		require.NoError(t, err)
		require.Equal(t, f.expected, value)
		after, at := qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
		missing := f.w
		missing.Account.AccountProof = nil
		root, journal = qualSP224State(t, f.s)
		value, err = read(missing)
		require.ErrorIs(t, err, ErrInvalidAccountWitness)
		require.Nil(t, value)
		after, at = qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
		root, journal = qualSP224State(t, f.s)
		value, err = read(f.w)
		require.NoError(t, err)
		require.Equal(t, f.expected, value)
		after, at = qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	})
	t.Run("absent item", func(t *testing.T) {
		f, key := qualCanonicalAbsenceFixture(t)
		root, journal := qualSP224State(t, f.s)
		require.NoError(t, qualReadCanonicalAbsence(f, key, f.w, f.limit))
		after, at := qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
		missing := f.w
		missing.Account.AccountProof = nil
		root, journal = qualSP224State(t, f.s)
		require.ErrorIs(t, qualReadCanonicalAbsence(f, key, missing, f.limit), ErrInvalidAccountWitness)
		after, at = qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
		root, journal = qualSP224State(t, f.s)
		require.NoError(t, qualReadCanonicalAbsence(f, key, f.w, f.limit))
		after, at = qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	})
}
