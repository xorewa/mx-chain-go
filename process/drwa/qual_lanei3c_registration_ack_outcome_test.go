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

// The restart reconciliation reads the history of every pending reference.
// The returned outcome is the first of the most severe class, so a later
// reference's node-local or pending class is never hidden behind an earlier
// reference's unavailable refusal; a refusal alone stays the public-class
// unavailable outcome (it never carries the execution marker).
func TestQualLaneI3CRegistrationAckRestartKeepsWorstClass(t *testing.T) {
	local := vm.DRWALocalRecordFault("registration ACK historical header", ErrFinalityImport, storage.ErrKeyNotFound)
	pending := vm.DRWAWorkPending(ErrFinalityImport)
	cases := []struct {
		name   string
		causes []error
		want   error
		class  vm.DRWAErrorClass
	}{
		{"refusal then node-local", []error{ErrFinalityImport, local}, local, vm.DRWANodeLocal},
		{"pending then node-local", []error{pending, local}, local, vm.DRWANodeLocal},
		{"node-local then refusal", []error{local, ErrFinalityImport}, local, vm.DRWANodeLocal},
		{"refusal then pending", []error{ErrFinalityImport, pending}, pending, vm.DRWAPending},
		{"pending then refusal", []error{pending, ErrFinalityImport}, pending, vm.DRWAPending},
		{"refusal only", []error{ErrFinalityImport, ErrFinalityImport}, ErrRegistrationAckUnavailable, vm.DRWADeterministic},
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
			w.observer.refs = []RegistrationAckReferenceSnapshot{w.ref, claudeRegackCloneRef(w.ref)}
			calls := 0
			retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer}
			retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
				cause := tc.causes[calls]
				calls++
				return nil, nil, cause
			}
			w.app().retention = retention
			err := w.app().reconcileCurrentApplicationSettlement(context.Background())
			require.Equal(t, len(tc.causes), calls, "every pending reference is read")
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, tc.want)
			if tc.class == vm.DRWADeterministic {
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			}
			require.Zero(t, w.observer.releaseCalls)
		})
	}

	// The pure ordering, including the absent outcomes.
	require.NoError(t, registrationAckWorseOutcome(nil, nil))
	require.Equal(t, local, registrationAckWorseOutcome(nil, local))
	require.Equal(t, local, registrationAckWorseOutcome(local, nil))
	require.Equal(t, ErrFinalityImport, registrationAckWorseOutcome(ErrFinalityImport, ErrRegistrationAckUnavailable))
}

// The read-only selection keeps a refusal of the history source as the
// unavailable outcome: public class, no execution marker, cause replaced.
func TestQualLaneI3CRegistrationAckSelectionRefusalStaysPublic(t *testing.T) {
	w := newClaudeRegackWorld(t)
	w.advance(t)
	retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer}
	retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
		return nil, nil, ErrFinalityImport
	}
	w.app().retention = retention
	_, err := w.selection.SelectRetained(context.Background(), w.token, w.ids[1])
	require.Equal(t, ErrRegistrationAckUnavailable, err)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}
