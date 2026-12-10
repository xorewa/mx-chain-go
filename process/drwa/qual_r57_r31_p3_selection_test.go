package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An unavailable reader never produces a selected record. It is used only
// to observe that incomplete detached queries stop at the local contract.
func TestQualR57R31P3IncompleteSelectionCoordinates(t *testing.T) {
	w, _, header, _, binding := entry280Fixture(t, nil)
	root, journal := qualSP224State(t, w.store)
	calls := 0
	reader := &entry280Records{
		err:    errF09Probe,
		onRead: func() { calls++ },
	}
	selection := &syntheticInitialSupplyActionSelection{records: reader}
	for _, tc := range []struct {
		name   string
		change func(*nativeInitialSupplyProfileBinding)
	}{
		{"scope absent", func(b *nativeInitialSupplyProfileBinding) { b.scope = nil }},
		{"token absent", func(b *nativeInitialSupplyProfileBinding) { b.view.token = nil }},
		{"epoch absent", func(b *nativeInitialSupplyProfileBinding) { b.view.cebEpoch = 0 }},
		{"CEB hash absent", func(b *nativeInitialSupplyProfileBinding) { b.view.cebHash = nil }},
		{"digest absent", func(b *nativeInitialSupplyProfileBinding) { b.digest = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := cloneInitialSupplyProfileBinding(binding)
			tc.change(&query)
			got, err := selection.read(header, query)
			require.ErrorIs(t, err, errInitialSupplyActionSelectionUnavailable)
			require.Equal(t, syntheticInitialSupplySelectionRecord{}, got)
			require.Zero(t, calls)
		})
	}
	// A complete query is passed to the unavailable reader; the reader
	// still refuses, and no selection or native authorization is emitted.
	got, err := selection.read(header, binding)
	require.ErrorIs(t, err, errF09Probe)
	require.Equal(t, syntheticInitialSupplySelectionRecord{}, got)
	require.Equal(t, 1, calls)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
