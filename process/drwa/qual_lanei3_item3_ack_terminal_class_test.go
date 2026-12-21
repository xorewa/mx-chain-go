package drwa

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// laneI3Item3WriterSource fails the read of one execution-result writer
// record; every other read is the world's.
type laneI3Item3WriterSource struct {
	*registrationAckApplicationTestSource
	hash []byte
	err  error
}

func (s *laneI3Item3WriterSource) ExecutionResult(hash []byte, epoch uint32) ([]byte, error) {
	if bytes.Equal(hash, s.hash) {
		return nil, s.err
	}
	return s.registrationAckApplicationTestSource.ExecutionResult(hash, epoch)
}

// laneI3Item3StopRetention records the observer's stop requests.
type laneI3Item3StopRetention struct {
	*claudeRegackRetention
	stops chan error
}

func (r *laneI3Item3StopRetention) StopOnRegistrationAckFault(err error) {
	r.stops <- err
}

func laneI3Item3TerminalWorld(t *testing.T) (*claudeRegackWorld, *laneI3Item3StopRetention, []byte) {
	t.Helper()
	w := newClaudeRegackWorld(t)
	_, finalHash := w.advance(t)
	pendingRecords := make([]RegistrationAckRecordSnapshot, 0, len(w.records))
	for _, record := range w.records {
		if record.Unit != dataRetriever.ExecutionResultsUnit {
			pendingRecords = append(pendingRecords, record)
		}
	}
	w.retained(w.ref, pendingRecords)
	retention := &laneI3Item3StopRetention{claudeRegackRetention: &claudeRegackRetention{registrationAckSourceObserver: w.observer}, stops: make(chan error, 4)}
	retention.history = func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
		return nil, nil, ErrFinalityImport
	}
	w.app().retention = retention
	return w, retention, finalHash
}

// The final tuple is published before the execution results it names are
// written (process/block/shardblock.go CommitBlock: updateState sets the
// final block info, saveExecutedData then writes the results, and only then
// is the writer publication observed). The restart/wake observer classes the
// read of the final tuple's own writer record against that publication:
// a record not held above the last publication is pending (retried at the
// next wake, never a stop), the same miss at or below it is this node's own
// record fault (node-local: the node stops), and a refusal of committed data
// leaves the reference held (public class, no stop).
func TestQualLaneI3Item3RegistrationAckTerminalClasses(t *testing.T) {
	w, retention, finalHash := laneI3Item3TerminalWorld(t)
	app := w.app()
	source := w.owner.args.Source.(*registrationAckApplicationTestSource)
	defer func() { w.owner.args.Source = source }()

	// Deterministic: the history refusal keeps the reference held.
	err := app.reconcileCurrentApplicationSettlement(context.Background())
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, registrationAckTerminalRefused, app.applyTerminalOutcome(err))
	require.Empty(t, retention.stops)
	require.Zero(t, w.observer.releaseCalls)

	// Pending: the final tuple's writer record is not yet held and the
	// writer has not published this tuple.
	w.owner.args.Source = &laneI3Item3WriterSource{registrationAckApplicationTestSource: source, hash: finalHash, err: storage.ErrKeyNotFound}
	require.Zero(t, w.owner.RegistrationApplicationWriterPublished())
	err = app.reconcileCurrentApplicationSettlement(context.Background())
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Equal(t, registrationAckTerminalRetry, app.applyTerminalOutcome(err))
	require.Empty(t, retention.stops)

	// The writer publishes this final tuple: the same miss is now this
	// node's own record fault.
	w.owner.ObserveRegistrationApplicationWriterPublication()
	require.Equal(t, w.info.GetNonce(), w.owner.RegistrationApplicationWriterPublished())
	err = app.reconcileCurrentApplicationSettlement(context.Background())
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Equal(t, registrationAckTerminalStop, app.applyTerminalOutcome(err))
	require.ErrorIs(t, laneI3Item3Stopped(t, retention.stops), storage.ErrKeyNotFound)

	// Any other store error of the writer record is node-local even while
	// the tuple is in flight.
	w.owner.args.Source = &laneI3Item3WriterSource{registrationAckApplicationTestSource: source, hash: finalHash, err: storage.ErrDBIsClosed}
	app.writerPublished.Store(0)
	err = app.reconcileCurrentApplicationSettlement(context.Background())
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, storage.ErrDBIsClosed)

	// The final header named by the tuple is written by its own commit
	// before any later tuple names it: a miss is node-local.
	delete(w.source.headers, string(finalHash))
	w.owner.args.Source = source
	err = app.reconcileCurrentApplicationSettlement(context.Background())
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorContains(t, err, "header not held")
	require.Zero(t, w.observer.releaseCalls)
}

// The publication records the highest final tuple the writer has written.
func TestQualLaneI3Item3RegistrationAckWriterPublication(t *testing.T) {
	w, _, _ := laneI3Item3TerminalWorld(t)
	w.owner.ObserveRegistrationApplicationWriterPublication()
	high := w.info.GetNonce()
	require.Equal(t, high, w.owner.RegistrationApplicationWriterPublished())
	// A lower tuple never lowers it.
	previous := w.info
	w.info = &laneI3Item3BlockInfo{BlockInfo: previous, nonce: high - 1}
	w.owner.ObserveRegistrationApplicationWriterPublication()
	require.Equal(t, high, w.owner.RegistrationApplicationWriterPublished())
	w.info = previous
	require.Zero(t, (&FinalityImport{}).RegistrationApplicationWriterPublished())

	// The rule itself.
	published := func() uint64 { return 10 }
	require.True(t, RegistrationAckWriterInFlight(11, published, storage.ErrKeyNotFound))
	require.False(t, RegistrationAckWriterInFlight(10, published, storage.ErrKeyNotFound))
	require.False(t, RegistrationAckWriterInFlight(11, published, storage.ErrDBIsClosed))
	require.False(t, RegistrationAckWriterInFlight(11, nil, storage.ErrKeyNotFound))
	fault := registrationAckWriterRecordFault("writer", 10, published, storage.ErrKeyNotFound)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
	require.ErrorIs(t, fault, storage.ErrKeyNotFound)
	fault = registrationAckWriterRecordFault("writer", 11, published, storage.ErrKeyNotFound)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(fault))
	require.ErrorIs(t, fault, vm.ErrDRWANativeWorkPending)
}

type laneI3Item3BlockInfo struct {
	common.BlockInfo
	nonce uint64
}

func (i *laneI3Item3BlockInfo) GetNonce() uint64 { return i.nonce }

// The running observer maps its outcome: a node-local fault requests the
// stop, pending work and refusals do not.
func TestQualLaneI3Item3RegistrationAckObserverStops(t *testing.T) {
	w, retention, finalHash := laneI3Item3TerminalWorld(t)
	app := w.app()
	source := w.owner.args.Source.(*registrationAckApplicationTestSource)
	defer func() { w.owner.args.Source = source }()
	w.owner.args.Source = &laneI3Item3WriterSource{registrationAckApplicationTestSource: source, hash: finalHash, err: storage.ErrKeyNotFound}

	ctx, cancel := context.WithCancel(context.Background())
	worker := &RegistrationAckShardTerminalObserver{owner: app, wake: make(chan struct{}, 1), done: make(chan struct{}), stop: cancel}
	app.terminal = worker
	go worker.run(ctx)
	defer func() { require.NoError(t, worker.Close()) }()

	// In flight: no stop.
	worker.notify()
	laneI3Item3Quiet(t, worker)
	require.Empty(t, retention.stops)

	// Published: the observer stops the node with the record fault.
	w.owner.ObserveRegistrationApplicationWriterPublication()
	stopped := laneI3Item3Stopped(t, retention.stops)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(stopped))
	require.ErrorIs(t, stopped, storage.ErrKeyNotFound)

	// A refusal alone never stops.
	w.owner.args.Source = source
	worker.notify()
	laneI3Item3Quiet(t, worker)
	require.Empty(t, retention.stops)
	require.Equal(t, registrationAckTerminalRefused, app.applyTerminalOutcome(ErrRegistrationAckUnavailable))
	require.Equal(t, registrationAckTerminalDone, app.applyTerminalOutcome(nil))
}

// laneI3Item3Quiet waits until the observer has taken the wake and finished
// its run.
func laneI3Item3Quiet(t *testing.T, worker *RegistrationAckShardTerminalObserver) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		worker.mu.Lock()
		idle := worker.active == nil && len(worker.wake) == 0
		worker.mu.Unlock()
		if idle {
			// One more scheduling round for a run that took the wake but
			// has not yet registered its cancel.
			time.Sleep(50 * time.Millisecond)
			worker.mu.Lock()
			idle = worker.active == nil && len(worker.wake) == 0
			worker.mu.Unlock()
			if idle {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.Fail(t, "the observer did not become idle")
}

// laneI3Item3SourceRecords answers each terminal reference's source-record
// read in turn.
type laneI3Item3SourceRecords struct {
	*laneI3Item3StopRetention
	answers []error
	calls   int
}

func (r *laneI3Item3SourceRecords) RegistrationAckSourceRecords(RegistrationAckReferenceSnapshot) ([]RegistrationAckRecordSnapshot, error) {
	err := r.answers[r.calls]
	r.calls++
	return nil, err
}

// The terminal reconciliation keeps the most severe class across its
// references: an earlier reference's refusal never hides a later one's
// node-local fault.
func TestQualLaneI3Item3RegistrationAckTerminalKeepsWorstClass(t *testing.T) {
	w, stop, _ := laneI3Item3TerminalWorld(t)
	app := w.app()
	app.local = &registrationLocalSource{}
	local := vm.DRWALocalRecordFault("registration ACK source records", ErrFinalityImport, storage.ErrKeyNotFound)
	retention := &laneI3Item3SourceRecords{laneI3Item3StopRetention: stop, answers: []error{ErrFinalityImport, local}}
	app.retention = retention
	w.observer.refs = []RegistrationAckReferenceSnapshot{w.ref, claudeRegackCloneRef(w.ref)}
	err := app.reconcileTerminal(context.Background())
	require.Equal(t, 2, retention.calls, "every reference is observed")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Equal(t, registrationAckTerminalStop, app.applyTerminalOutcome(err))
	require.ErrorIs(t, laneI3Item3Stopped(t, stop.stops), storage.ErrKeyNotFound)
	require.Zero(t, w.observer.releaseCalls)
}

// laneI3Item3Stopped returns the one stop request, failing if none arrives.
func laneI3Item3Stopped(t *testing.T, stops chan error) error {
	t.Helper()
	select {
	case err := <-stops:
		return err
	case <-time.After(10 * time.Second):
		require.Fail(t, "no stop was requested")
	}
	return nil
}
