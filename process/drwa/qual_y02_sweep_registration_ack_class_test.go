package drwa

import (
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The same historical source feeds a read-only selection and the restart
// observer. Its cause class must not turn into a deterministic unavailable
// result while the original reference remains held.
func TestQualY02HistoricalRegistrationAckCauseReachesCallers(t *testing.T) {
	cases := []struct {
		name  string
		cause error
		class vm.DRWAErrorClass
	}{
		{"missing own-store record", vm.DRWALocalRecordFault("registration ACK historical header", storage.ErrKeyNotFound), vm.DRWANodeLocal},
		{"valid reference awaits history", vm.DRWAWorkPending(ErrRegistrationAckUnavailable), vm.DRWAPending},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newClaudeRegackWorld(t)
			w.advance(t)
			retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer}
			retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
				return nil, nil, tc.cause
			}
			w.app().retention = retention
			beforeRef, beforeRecords := w.observer.selected.Snapshot()
			_, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
			require.Error(t, err)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err), "read-only selection must retain the source class")
			require.ErrorIs(t, err, tc.cause)
			afterRef, afterRecords := w.observer.selected.Snapshot()
			require.Equal(t, beforeRef, afterRef)
			require.Equal(t, beforeRecords, afterRecords)
			require.Zero(t, w.observer.releaseCalls)
		})
	}
}

func TestQualY02HistoricalRegistrationAckCauseReachesRestartObserver(t *testing.T) {
	cases := []struct {
		name  string
		cause error
		class vm.DRWAErrorClass
	}{
		{"missing own-store record", vm.DRWALocalRecordFault("registration ACK historical header", storage.ErrKeyNotFound), vm.DRWANodeLocal},
		{"valid reference awaits history", vm.DRWAWorkPending(ErrRegistrationAckUnavailable), vm.DRWAPending},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newClaudeRegackWorld(t)
			w.advance(t)
			pendingRecords := make([]RegistrationAckRecordSnapshot, 0, len(w.records))
			for _, record := range w.records {
				if record.Unit != dataRetriever.ExecutionResultsUnit {
					pendingRecords = append(pendingRecords, record)
				}
			}
			w.retained(w.ref, pendingRecords)
			retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer}
			retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
				return nil, nil, tc.cause
			}
			w.app().retention = retention
			beforeRef, beforeRecords := w.observer.selected.Snapshot()
			err := w.app().reconcileCurrentApplicationSettlement(context.Background())
			require.Error(t, err)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err), "restart reconciliation must retain the source class")
			require.ErrorIs(t, err, tc.cause)
			afterRef, afterRecords := w.observer.selected.Snapshot()
			require.Equal(t, beforeRef, afterRef)
			require.Equal(t, beforeRecords, afterRecords)
			require.Zero(t, w.observer.releaseCalls)
		})
	}
}
