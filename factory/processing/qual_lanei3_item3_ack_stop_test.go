package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// The terminal observer's node-local fault stops the node through the
// internal DRWA stop request; a fault the native window policy already
// recorded keeps that policy's decision (stop, or a confined degraded
// continuation), so the observer never re-decides it.
func TestQualLaneI3Item3RegistrationAckStopPath(t *testing.T) {
	var stops []string
	evidence := &drwaFinalityEvidence{stopNode: func(description string) { stops = append(stops, description) }}
	fault := vm.DRWALocalRecordFault("registration ACK final execution result", drwa.ErrFinalityImport, storage.ErrKeyNotFound)
	evidence.StopOnRegistrationAckFault(fault)
	require.Len(t, stops, 1)
	require.Contains(t, stops[0], "DRWA registration ACK observation fault of this node")
	require.Contains(t, stops[0], storage.ErrKeyNotFound.Error())

	recorded := &drwaFinalityEvidence{stopNode: func(description string) { stops = append(stops, description) }}
	recorded.windowFault = vm.DRWALocalRecordFault("recordNativeWindowFault", errors.New("SYNTHETIC: confined native history fault"))
	recorded.StopOnRegistrationAckFault(errors.Join(drwa.ErrFinalityImport, recorded.windowFault))
	require.Len(t, stops, 1, "the window policy keeps its decision")
	recorded.StopOnRegistrationAckFault(fault)
	require.Len(t, stops, 2, "any other node-local fault stops the node")

	evidence.StopOnRegistrationAckFault(nil)
	(*drwaFinalityEvidence)(nil).StopOnRegistrationAckFault(fault)
	require.Len(t, stops, 2)
}

// Y02 High 1: a failed write of this node's own retention journal is a
// node-local record fault, kept for every later use of the retention; the
// store cause is kept, so a closed store stays a confined history fault.
func TestQualLaneI3Item3RetentionJournalWriteFault(t *testing.T) {
	for name, cause := range map[string]error{"closed": leveldb.ErrClosed, "I/O": errors.New("SYNTHETIC: journal write")} {
		p := &drwaFinalityEvidenceRetention{maxEntries: 4, maxBytes: 4096,
			store: &storageStubs.StorerStub{PutCalled: func([]byte, []byte) error { return cause }}}
		err := p.persist([]finalityEvidencePin{})
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
		require.ErrorIs(t, err, cause, name)
		require.ErrorIs(t, p.failure, cause, name)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(p.failure), name)
		require.Equal(t, errors.Is(cause, leveldb.ErrClosed), nativeHistoryFaultConfined(err), name)
	}
}
