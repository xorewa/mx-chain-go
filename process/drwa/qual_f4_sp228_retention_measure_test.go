package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Repeated lawful synthetic proposals followed by ordinary expiry. Track the
// live reservation independently of retained terminal history on the native
// store; neither observed sizes nor fixture limits select a real D03 budget.
func TestQualF4SP228LawfulReservationRetention(t *testing.T) {
	w := sp228WorldNew(t, 3, 2, 1)
	var history [][]byte
	aggregateKey := append([]byte(governedActionPrefix+"active@"), qualRecordFrame([]byte("n"), []byte(sp228Token))...)
	for round := 0; round < 3; round++ {
		w.expect(sp228Token, nil, nil)
		gasMeter, off := sp238Metered(w.store)
		var ordinary [][]byte
		for j := 0; j < 2; j++ {
			var id []byte
			work := gasMeter.measure(t, func() error {
				var err error
				id, err = w.ordinaryProposal(sp228Token)
				return err
			})
			ordinary = append(ordinary, id)
			t.Logf("round=%d ordinary=%d store_work=%+v", round, j, work)
		}
		var protected []byte
		recovery := gasMeter.measure(t, func() error {
			var err error
			protected, err = w.recover(sp228Token, false, scopedIRA)
			return err
		})
		_, key, value, err := w.g.load(protected)
		require.NoError(t, err)
		w.expect(sp228Token, ordinary, [][]byte{protected})
		aggregate := qualRegistryValue(t, w.store, string(aggregateKey))
		require.Equal(t, qualSP228EncodedLength(t, 2, 1, 32), uint64(len(aggregate)))
		t.Logf("round=%d protected_work=%+v live_record_bytes=%d aggregate_bytes=%d", round, recovery, len(key)+len(value), len(aggregate))
		off()
		_, _, err = w.boundary.Commit()
		require.NoError(t, err)
		w.store = qualSP224Reopen(t, w.store)
		w.open()
		w.expect(sp228Token, ordinary, [][]byte{protected})
		w.at(w.now + 20)
		for _, id := range append(ordinary, protected) {
			require.NoError(t, w.expire(id))
		}
		history = append(history, protected)
		w.expect(sp228Token, nil, nil)
		aggregate = qualRegistryValue(t, w.store, string(aggregateKey))
		require.Equal(t, qualSP228EncodedLength(t, 0, 0, 32), uint64(len(aggregate)))
		retainedBytes := 0
		for _, id := range history {
			record, key, raw, err := w.g.load(id)
			require.NoError(t, err)
			require.Equal(t, "EXPIRED", record.status)
			retainedBytes += len(key) + len(raw)
		}
		t.Logf("round=%d reclaimed_live_slots=%d aggregate_bytes=%d retained_protected_terminal_records=%d retained_terminal_bytes=%d",
			round, len(ordinary)+1, len(aggregate), len(history), retainedBytes)
		_, _, err = w.boundary.Commit()
		require.NoError(t, err)
		w.store = qualSP224Reopen(t, w.store)
		w.open()
	}
	require.Len(t, history, 3)
}
