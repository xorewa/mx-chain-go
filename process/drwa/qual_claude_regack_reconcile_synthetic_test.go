package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// Synthetic test only (Claude regack coverage, 254-R4). Settlement and
// dismissal reconciliation over the labelled synthetic component world.

// pending returns the held records without the settled execution result.
func (w *claudeRegackWorld) pending() []RegistrationAckRecordSnapshot {
	var out []RegistrationAckRecordSnapshot
	for _, r := range claudeRegackCloneRecords(w.records) {
		if r.Unit != dataRetriever.ExecutionResultsUnit {
			out = append(out, r)
		}
	}
	return out
}

func TestQualClaudeRegackSyntheticReconcileRefusals(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	results := []data.BaseExecutionResultHandler{w.settled}
	unchanged := func(name string) {
		t.Helper()
		ref, records := w.observer.selected.Snapshot()
		require.Equal(t, w.ref, ref, name)
		require.Equal(t, w.records, records, name)
	}
	fault := errors.New("synthetic fault")

	// Reference read fails, or there is no reference.
	w.observer.refsErr = fault
	require.ErrorIs(t, c.reconcile(results, true), fault)
	w.observer.refsErr = nil
	refs := w.observer.refs
	w.observer.refs = nil
	require.NoError(t, c.reconcile(results, true))
	w.observer.refs = refs

	// Authorization refused before and after the root check.
	authorize := c.authorize
	c.authorize = func() error { return fault }
	require.ErrorIs(t, c.reconcile(results, true), fault)
	calls := 0
	c.authorize = func() error {
		calls++
		if calls > 1 {
			return fault
		}
		return nil
	}
	require.ErrorIs(t, c.reconcile(results, true), fault)
	require.Equal(t, 2, calls)
	c.authorize = authorize
	unchanged("authorization")

	// A reference of another shard.
	other := claudeRegackCloneRef(w.ref)
	other.Shard = 1
	w.observer.refs = []RegistrationAckReferenceSnapshot{other}
	require.ErrorIs(t, c.reconcile(results, true), ErrRegistrationAckUnavailable)
	w.observer.refs = refs

	// Source records unavailable.
	w.observer.recordsErr = fault
	require.ErrorIs(t, c.reconcile(results, true), fault)
	w.observer.recordsErr = nil

	// A nil result.
	require.ErrorIs(t, c.reconcile([]data.BaseExecutionResultHandler{nil}, true), ErrRegistrationAckUnavailable)

	// A result for an unrelated header is skipped.
	unrelated := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: w.hash, HeaderNonce: w.header.Nonce,
		HeaderRound: w.header.Round, HeaderEpoch: w.header.Epoch, RootHash: w.root}}
	require.NoError(t, c.reconcile([]data.BaseExecutionResultHandler{unrelated}, true))
	unchanged("unrelated")

	// The origin header binds nonce, epoch and round of the result.
	for _, edit := range []func(*block.BaseExecutionResult){
		func(r *block.BaseExecutionResult) { r.HeaderNonce++ },
		func(r *block.BaseExecutionResult) { r.HeaderEpoch++ },
		func(r *block.BaseExecutionResult) { r.HeaderRound++ },
	} {
		changed := *w.settled.BaseExecutionResult
		edit(&changed)
		require.ErrorIs(t, c.reconcile([]data.BaseExecutionResultHandler{&changed}, true), ErrRegistrationAckUnavailable)
	}
	// A held header record whose bytes do not hash to its identity.
	tampered := claudeRegackCloneRecords(w.records)
	for i := range tampered {
		if tampered[i].Unit == dataRetriever.BlockHeaderUnit {
			tampered[i].Record = append(tampered[i].Record, 0)
		}
	}
	w.retained(w.ref, tampered)
	require.ErrorIs(t, c.reconcile(results, true), ErrRegistrationAckUnavailable)
	w.retained(w.ref, w.records)

	// The result root is not a held trie node.
	rootless := *w.settled.BaseExecutionResult
	rootless.RootHash = bytes.Repeat([]byte{7}, len(w.laterRoot))
	require.ErrorIs(t, c.reconcile([]data.BaseExecutionResultHandler{&rootless}, true), ErrRegistrationAckUnavailable)

	// The held paths cannot be reopened within the evidence bound.
	limit := w.owner.args.RecipientEvidenceBytes
	w.owner.args.RecipientEvidenceBytes = 1
	require.ErrorIs(t, c.reconcile(results, true), ErrRegistrationAckUnavailable)
	w.owner.args.RecipientEvidenceBytes = limit

	// An unencodable settled result view.
	require.Error(t, c.reconcile([]data.BaseExecutionResultHandler{&claudeRegackUnencodable{BaseExecutionResultHandler: w.settled}}, true))

	// The current tuple changed before retention.
	require.ErrorIs(t, c.reconcileWithCurrent(results, true, func() error { return fault }), fault)

	// Retention of the settled result fails.
	w.observer.retainErr = fault
	require.ErrorIs(t, c.reconcile(results, true), fault)
	w.observer.retainErr = nil
	unchanged("refusals")

	// Idempotent settlement with a passing current check.
	require.NoError(t, c.reconcileWithCurrent(results, true, func() error { return nil }))
	unchanged("idempotent")
}

func TestQualClaudeRegackSyntheticReconcileDismissal(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	results := []data.BaseExecutionResultHandler{w.settled}
	// A settled origin cannot be dismissed.
	require.ErrorIs(t, c.reconcile(results, false), ErrRegistrationAckUnavailable)
	require.ErrorIs(t, w.owner.ObserveRegistrationApplicationDismissal(results), ErrRegistrationAckUnavailable)

	// A pending origin without the dismissal capability is not dismissed.
	pending := w.pending()
	w.retained(w.ref, pending)
	w.app().retention = &claudeRegackPlainRetention{registrationAckSourceObserver: w.observer}
	require.ErrorIs(t, c.reconcile(results, false), ErrRegistrationAckUnavailable)

	// The journal dismissal itself fails, then succeeds once with the exact
	// reference and origin hash.
	fault := errors.New("synthetic dismissal fault")
	retention := &claudeRegackRetention{registrationAckSourceObserver: w.observer, dismiss: func(*RegistrationAckDismissedApplication) error { return fault }}
	w.app().retention = retention
	require.ErrorIs(t, c.reconcile(results, false), fault)
	retention.dismiss = nil
	retention.dismissed = nil
	require.NoError(t, c.reconcile(results, false))
	require.Len(t, retention.dismissed, 1)
	require.Equal(t, w.ref, retention.dismissed[0].reference)
	require.Equal(t, w.nextHash, retention.dismissed[0].hash)
	ref, records := w.observer.selected.Snapshot()
	require.Equal(t, w.ref, ref)
	require.Equal(t, pending, records)
}
