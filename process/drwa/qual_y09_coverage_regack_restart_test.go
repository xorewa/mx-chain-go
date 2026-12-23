package drwa

import (
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

func y09PendingRegistrationWorld(t *testing.T) *claudeRegackWorld {
	t.Helper()
	w := newClaudeRegackWorld(t)
	w.advance(t)
	pending := make([]RegistrationAckRecordSnapshot, 0, len(w.records))
	for _, record := range w.records {
		if record.Unit != dataRetriever.ExecutionResultsUnit {
			pending = append(pending, record)
		}
	}
	w.retained(w.ref, pending)
	return w
}

func TestY09RegistrationAckRestartRetainsUnprovedHistoricalReference(t *testing.T) {
	t.Run("no history source", func(t *testing.T) {
		w := y09PendingRegistrationWorld(t)
		w.app().retention = &claudeRegackPlainRetention{registrationAckSourceObserver: w.observer}
		before := w.pending()
		reference, records := w.observer.selected.Snapshot()
		require.NoError(t, w.app().reconcileCurrentApplicationSettlement(context.Background()))
		afterReference, afterRecords := w.observer.selected.Snapshot()
		require.Equal(t, reference, afterReference)
		require.Equal(t, records, afterRecords)
		require.Equal(t, before, afterRecords)
		require.Zero(t, w.observer.releaseCalls)
	})
	t.Run("wrong history anchor", func(t *testing.T) {
		w := y09PendingRegistrationWorld(t)
		retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer}
		retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
			return nil, w.settled, nil
		}
		w.app().retention = retention
		_, records := w.observer.selected.Snapshot()
		require.ErrorIs(t, w.app().reconcileCurrentApplicationSettlement(context.Background()), ErrRegistrationAckUnavailable)
		_, after := w.observer.selected.Snapshot()
		require.Equal(t, records, after)
		require.Zero(t, w.observer.releaseCalls)
	})
	t.Run("matching historical source", func(t *testing.T) {
		w := y09PendingRegistrationWorld(t)
		retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer}
		retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
			return w.info, w.settled, nil
		}
		w.app().retention = retention
		require.NoError(t, w.app().reconcileCurrentApplicationSettlement(context.Background()))
		_, records := w.observer.selected.Snapshot()
		require.Equal(t, dataRetriever.ExecutionResultsUnit, records[len(records)-1].Unit)
		require.Equal(t, w.nextHash, records[len(records)-1].Hash)
	})
}
