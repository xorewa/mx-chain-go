package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The class consumer's occupancy read sees the same ordinary and protected
// members before and after a committed reopen. Empty and singleton tests
// count both categories; they are observations, not authority to retire.
func TestQualR41SP228CanonicalOccupancyReadback(t *testing.T) {
	w := sp228WorldNew(t, 3, 2, 1)
	check := func(ordinary, protected uint64) {
		observed, err := w.g.liveTokenActions([]byte(sp228Token))
		require.NoError(t, err)
		require.Equal(t, ordinary, observed.ordinary)
		require.Equal(t, protected, observed.protected)
		require.Equal(t, ordinary+protected, observed.total)
		require.Len(t, observed.members, int(ordinary+protected))
	}
	check(0, 0)
	// Root/network observations have no token aggregate.
	members, key, raw, err := w.g.active(&governedActionRecord{})
	require.NoError(t, err)
	require.Empty(t, members)
	require.Empty(t, key)
	require.Empty(t, raw)
	recovery, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	check(0, 1)
	ordinary, err := w.ordinaryProposal(sp228Token)
	require.NoError(t, err)
	check(1, 1)
	record, _, _, err := w.g.load(recovery)
	require.NoError(t, err)
	members, _, _, err = w.g.active(record)
	require.NoError(t, err)
	require.Len(t, members, 2)
	_, _, err = w.boundary.Commit()
	require.NoError(t, err)
	w.store = qualSP224Reopen(t, w.store)
	w.open()
	check(1, 1)

	w.at(w.now + 20)
	require.NoError(t, w.expire(recovery))
	check(1, 0)
	require.NoError(t, w.expire(ordinary))
	check(0, 0)
	// A retained terminal document is not a live aggregate member.
	record, _, _, err = w.g.load(recovery)
	require.NoError(t, err)
	w.refused("retained terminal member", errGovernedActionRecord, func() error { _, _, _, err := w.g.active(record); return err })

	// Absence is not a canonical empty aggregate for class consumers.
	w.refused("nil token", errGovernedActionRecord, func() error { _, err := w.g.liveTokenActions(nil); return err })
	w.refused("missing aggregate", errGovernedActionRecord, func() error { _, err := w.g.liveTokenActions([]byte("UNSET-abcdef")); return err })
	w.refused("unavailable membership", errGovernedActionRecord, func() error {
		_, _, _, err := w.g.active(&governedActionRecord{
			proposal: governedActionProposal{token: []byte("UNSET-abcdef")},
		})
		return err
	})
}
