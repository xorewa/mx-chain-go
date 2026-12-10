package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Synthetic record comparison only, not an installed controller, competent
// source or evidence that issuance took place. The CEB uses the existing
// replica writer; the nonzero SupplyState is an explicitly labelled read
// specimen encoded by the native codec and retained in the native trie.
func TestQualFresh19SP248ControllerNativeCorrespondence(t *testing.T) {
	f := qualR24P3Candidate(t, 1, qualR24P3SelectedPlan(1), nil)
	defer f.end()
	records := f.owner.records
	state := f.state
	state.accounting = &supplyAccounting{cumulativeIssued: big.NewInt(500), liveSupply: big.NewInt(400), nextSupplyNonce: 8}
	raw, err := records.encodeSupplyRecord(&state)
	require.NoError(t, err)
	key, err := records.outerKey(supplyStatePrefix, f.view.token)
	require.NoError(t, err)
	qualRecordPut(t, f.store, key, raw)
	_, err = f.store.Commit()
	require.NoError(t, err)
	current := f.gate.current
	want := qual271State()
	for i := range want.history {
		for j := range want.history[i].snapshot.entries {
			want.history[i].snapshot.entries[j].token = string(f.view.token)
		}
	}
	expected := syntheticHoldingsCoordinate{qual271Programme, "synthetic-A", 1, 1, 1, 100}
	root, journal := qualSP224State(t, f.store)
	root = bytes.Clone(root)
	check := func(view lifecycleReadView, observed []byte, coord syntheticHoldingsCoordinate, snapshot syntheticProgrammeControlSnapshot, wantErr error) {
		t.Helper()
		before := cloneSyntheticControl(snapshot)
		err := checkSyntheticControllerSupplyCorrespondence(current, records, f.header, view, observed, coord, snapshot, qual271Limits)
		if wantErr == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, wantErr)
		}
		after, afterJournal := qualSP224State(t, f.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		retained, err := current.read(key)
		require.NoError(t, err)
		require.Equal(t, raw, retained)
		require.Equal(t, before, snapshot)
	}
	check(f.view, raw, expected, want, nil)
	for _, tc := range []struct {
		name string
		edit func(*syntheticHoldingsCoordinate, *syntheticProgrammeControlSnapshot)
	}{
		{"denominator", func(_ *syntheticHoldingsCoordinate, s *syntheticProgrammeControlSnapshot) {
			for i := range s.holdings {
				s.holdings[i].canonicalSupply = big.NewInt(500)
			}
		}},
		{"controller revision", func(_ *syntheticHoldingsCoordinate, s *syntheticProgrammeControlSnapshot) {
			s.version++
			for i := range s.holdings {
				s.holdings[i].recordVersion++
			}
		}},
		{"external supply revision", func(_ *syntheticHoldingsCoordinate, s *syntheticProgrammeControlSnapshot) {
			for i := range s.holdings {
				s.holdings[i].supplyVersion++
			}
		}},
		{"current header time", func(c *syntheticHoldingsCoordinate, s *syntheticProgrammeControlSnapshot) {
			c.at++
			for i := range s.holdings {
				s.holdings[i].at++
			}
		}},
		{"current policy revision", func(c *syntheticHoldingsCoordinate, s *syntheticProgrammeControlSnapshot) {
			c.policyVersion++
			for i := range s.holdings {
				s.holdings[i].policyVersion++
			}
		}},
		{"different subject", func(c *syntheticHoldingsCoordinate, _ *syntheticProgrammeControlSnapshot) {
			c.subject = "synthetic-unlisted"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coord, snapshot := expected, cloneSyntheticControl(want)
			tc.edit(&coord, &snapshot)
			check(f.view, raw, coord, snapshot, errSupplyAccounting)
			check(f.view, raw, expected, want, nil)
		})
	}
	// Read-only structural comparison of a supplied two-revision history.
	// Neither this labelled fixture nor successful comparison establishes a
	// competent correction, a current external record, or operational authority.
	t.Run("supplied correction history comparison only", func(t *testing.T) {
		corrected := cloneSyntheticControl(want)
		revision, holdings := qual271Correction(corrected)
		corrected.history = append(corrected.history, revision)
		corrected.holdings = holdings
		corrected.version++
		coord := expected
		coord.recordVersion++
		check(f.view, raw, coord, corrected, nil)

		for _, tc := range []struct {
			name string
			edit func(*syntheticProgrammeControlSnapshot)
		}{
			{"different predecessor", func(s *syntheticProgrammeControlSnapshot) {
				s.history[1].snapshot.predecessor++
			}},
			{"missing correction association", func(s *syntheticProgrammeControlSnapshot) {
				s.history[1].association = ""
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				inconsistent := cloneSyntheticControl(corrected)
				tc.edit(&inconsistent)
				check(f.view, raw, coord, inconsistent, errSupplyAccounting)
				check(f.view, raw, coord, corrected, nil)
			})
		}
	})
	t.Run("different native specimen", func(t *testing.T) {
		changed := state
		changed.accounting = &supplyAccounting{cumulativeIssued: big.NewInt(500), liveSupply: big.NewInt(400), nextSupplyNonce: 9}
		other, err := records.encodeSupplyRecord(&changed)
		require.NoError(t, err)
		require.NotEqual(t, raw, other)
		check(f.view, other, expected, want, errSupplyAccounting)
		check(f.view, raw, expected, want, nil)
	})
}
