package processing

import (
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// claudeExt4Observed is a window owner wired like a product node: a status
// handler and a stop channel, both recorded for the assertions.
type claudeExt4Observed struct {
	*claudeExt4Node
	status map[string]string
	stops  chan endProcess.ArgEndProcess
	held   int
}

func claudeExt4OpenObserved(t *testing.T, dir string, fresh bool, entries int) (*claudeExt4Observed, error) {
	t.Helper()
	o := &claudeExt4Observed{status: map[string]string{}, stops: make(chan endProcess.ArgEndProcess, 4)}
	n, err := claudeExt4OpenEntriesWith(t, dir, fresh, entries, func(e *drwaFinalityEvidence) {
		e.statusHandler = &statusHandler.AppStatusHandlerStub{SetStringValueHandler: func(key, value string) { o.status[key] = value }}
		pcf := &processComponentsFactory{coreData: &mock.CoreComponentsMock{ChanStopProcess: o.stops}}
		e.stopNode = pcf.drwaNativeHistoryStopper()
		e.parkNativeWindow = func() { o.held++ }
		e.nodeType = &nodeTypeProviderMock.NodeTypeProviderStub{GetTypeCalled: func() core.NodeType { return core.NodeTypeValidator }}
	})
	if err != nil {
		return nil, err
	}
	o.claudeExt4Node = n
	return o, nil
}

func (o *claudeExt4Observed) stopRequests() []endProcess.ArgEndProcess {
	var out []endProcess.ArgEndProcess
	for {
		select {
		case s := <-o.stops:
			out = append(out, s)
		default:
			return out
		}
	}
}

func claudeExt4Fault(op string, err error) error {
	return &process.DRWANativeWindowFault{Operation: op, SelfShard: 1, HeaderShard: 1, Epoch: 7, Round: 645, Nonce: 644, Err: err}
}

// Clauses 1-3 and 5 for a fault confined to native DRWA history (the
// history store is full): the cause is logged at once, the node is marked
// degraded through the status metrics, the revocation is durable before any
// later DRWA read proceeds, no stop is requested and ordinary reads continue.
func TestClaudeExt4Entry326ConfinedFaultDegradesAndContinues(t *testing.T) {
	dir := t.TempDir()
	o, err := claudeExt4OpenObserved(t, dir, true, 2)
	require.NoError(t, err)
	require.Equal(t, nativeHistoryStatusOK, o.status[metricDRWANativeHistoryStatus], "an installed history publishes ok")
	h := claudeExt4Shard(t, 1, 644)
	proof := claudeExt4Proof(t, h, 0x0f)
	o.save(h, proof)
	require.NoError(t, o.e.windowFault)

	next := claudeExt4Shard(t, 1, 645)
	pinErr := o.e.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, next.header, next.hash, next.raw, nil, nil)
	require.ErrorIs(t, pinErr, errNativeWindowCapacity)
	require.True(t, nativeHistoryFaultConfined(pinErr))
	out := claudeExt4CaptureLog(t, func() { o.e.RecordNativeWindowFault(claudeExt4Fault("pin BlockHeaderUnit", pinErr)) })
	for _, field := range []string{"DRWA native window fault", "operation = pin BlockHeaderUnit", "step = retain history",
		errNativeWindowCapacity.Error(), "role = validator", "shard = 1", "epoch = 7", "round = 645", "nonce = 644"} {
		require.Contains(t, out, field)
	}
	require.NotContains(t, out, "stopping the node")
	require.Equal(t, nativeHistoryStatusDegraded, o.status[metricDRWANativeHistoryStatus])
	// Durable before the next DRWA operation: the fsynced witness is empty
	// when RecordNativeWindowFault returns.
	witness, err := o.e.windowStore.db.Get(nativeWindowContinuityKey, nil)
	require.NoError(t, err)
	require.Empty(t, witness)
	require.True(t, o.e.windowRevoked)
	require.Empty(t, o.stopRequests(), "a confined fault leaves ordinary processing running")
	require.Zero(t, o.held)
	// Reads that do not depend on continuity keep serving native bytes.
	got, err := o.e.Proof(h.header.GetShardID(), h.hash)
	require.NoError(t, err)
	require.Equal(t, h.hash, got.GetHeaderHash())
	// Clause 6: restart is refused while continuity remains unproved.
	_, err = o.softRestart()
	require.ErrorIs(t, err, errNativeWindowContinuity)
}

// Clause 4 and 7: every continuity-dependent DRWA read fails closed while the
// node is degraded. These reads are made only by DRWA block execution
// (process/drwa nativeInitialShardHistory.go:49; drwaSelectedMetaReplay.go:207;
// drwaSelectedMetaResume.go:362; ReadNativeWindowRecord needs a live evaluated
// operation), so the degraded node cannot execute that block as others do:
// it requests a stop through the node's stop channel, once.
func TestClaudeExt4Entry326ContinuityReadsFailClosedAndStop(t *testing.T) {
	o, err := claudeExt4OpenObserved(t, t.TempDir(), true, 4096)
	require.NoError(t, err)
	defer o.close()
	m := claudeExt4Meta(t, 900)
	o.save(m, claudeExt4Proof(t, m, 0x0f))
	raw, err := o.e.RetainedMetaHeader(m.hash)
	require.NoError(t, err)
	require.Equal(t, m.raw, raw)
	got, err := qualReadNativeWindowRecord(t, o.e, dataRetriever.MetaBlockUnit, m.header, m.hash, m.header, m.hash)
	require.NoError(t, err)
	require.Equal(t, m.raw, got)

	o.e.RecordNativeWindowFault(claudeExt4Fault("pin ProofsUnit", nativeWindowStoreStep("retain history", leveldb.ErrClosed)))
	require.Empty(t, o.stopRequests(), "the closed-store fault itself is confined")
	_, err = o.e.RetainedMetaHeader(m.hash)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, leveldb.ErrClosed)
	_, err = qualReadNativeWindowRecord(t, o.e, dataRetriever.MetaBlockUnit, m.header, m.hash, m.header, m.hash)
	require.ErrorIs(t, err, leveldb.ErrClosed)
	stops := o.stopRequests()
	require.Len(t, stops, 1, "one stop request per node lifetime")
	require.Equal(t, common.DRWAExecutionFailure, stops[0].Reason)
	require.Contains(t, stops[0].Description, "DRWA block execution needs native history whose continuity is revoked")
	require.Zero(t, o.held)
}

// Clause 5 and 7: a fault not confined to native DRWA history concerns data
// used to validate or execute blocks. The revocation is still made durable
// first, then the node stops; the save is not held because its record can
// no longer be admitted at restart.
func TestClaudeExt4Entry326UnconfinedFaultStopsAfterDurableRevocation(t *testing.T) {
	for name, cause := range map[string]error{
		"execution_result_conflict":    nativeWindowStoreStep("retain history", errors.Join(vm.ErrDRWAExecution, errNativeWindowConflict)),
		"journal_copy_conflict":        nativeWindowStoreStep("retain history", errors.Join(vm.ErrDRWAExecution, drwa.ErrFinalityImport)),
		"native_record_inconsistent":   nativeWindowStep("verify record", vm.ErrDRWAExecution),
		"native_origin_unavailable":    errors.New("DRWA execution context unavailable: native result origin unavailable"),
		"registry_snapshot_refused":    nativeWindowStep("advance frontier", nativeWindowStep("reconcile registry", drwa.ErrFinalityImport)),
		"native_header_does_not_match": nativeWindowStep("origin header", vm.ErrDRWAExecution),
	} {
		t.Run(name, func(t *testing.T) {
			require.False(t, nativeHistoryFaultConfined(cause))
			dir := t.TempDir()
			o, err := claudeExt4OpenObserved(t, dir, true, 16)
			require.NoError(t, err)
			out := claudeExt4CaptureLog(t, func() { o.e.RecordNativeWindowFault(claudeExt4Fault("pin ExecutionResultsUnit", cause)) })
			require.Contains(t, out, "DRWA native window fault")
			require.Contains(t, out, "DRWA native history fault: stopping the node")
			witness, err := o.e.windowStore.db.Get(nativeWindowContinuityKey, nil)
			require.NoError(t, err)
			require.Empty(t, witness, "revocation is durable before the stop")
			stops := o.stopRequests()
			require.Len(t, stops, 1)
			require.Equal(t, common.DRWAExecutionFailure, stops[0].Reason)
			require.Contains(t, stops[0].Description, "DRWA native history fault concerns data used to validate or execute blocks")
			require.Zero(t, o.held)
			require.Equal(t, nativeHistoryStatusDegraded, o.status[metricDRWANativeHistoryStatus])
			o.e.RecordNativeWindowFault(cause)
			require.Empty(t, o.stopRequests(), "a later fault does not request a second stop")
			_, err = o.softRestart()
			require.ErrorIs(t, err, errNativeWindowContinuity)
		})
	}
}

// Clause 7: without a separate history the revocation cannot be made
// durable; the node stops. A stop channel that is full never blocks the
// save, and a node without a stop channel or status handler still records.
func TestClaudeExt4Entry326LegacyAndStopperEdges(t *testing.T) {
	stops := make(chan endProcess.ArgEndProcess, 1)
	pcf := &processComponentsFactory{coreData: &mock.CoreComponentsMock{ChanStopProcess: stops}}
	e := &drwaFinalityEvidence{stopNode: pcf.drwaNativeHistoryStopper()}
	e.RecordNativeWindowFault(errors.New("legacy capture refused"))
	require.Error(t, e.windowFault)
	require.Len(t, stops, 1)
	stop := <-stops
	require.Equal(t, common.DRWAExecutionFailure, stop.Reason)
	require.Contains(t, stop.Description, "cannot be made durable without a separate history")

	stops <- endProcess.ArgEndProcess{Reason: "already pending"}
	full := pcf.drwaNativeHistoryStopper()
	full("does not block")
	require.Len(t, stops, 1)

	require.Nil(t, (&processComponentsFactory{}).drwaNativeHistoryStopper())
	require.Nil(t, (&processComponentsFactory{coreData: &mock.CoreComponentsMock{}}).drwaNativeHistoryStopper())
	quiet := &drwaFinalityEvidence{}
	quiet.setNativeHistoryStatus(nativeHistoryStatusDegraded)
	quiet.requestNativeHistoryStop("no stop channel", nil)
	require.True(t, quiet.stopRequested)

	require.True(t, nativeHistoryFaultConfined(nativeWindowStoreStep("prune history", errors.New("disk write failed"))))
	require.True(t, nativeHistoryFaultConfined(nativeWindowStep("advance frontier", nativeWindowStoreStep("prune history", errors.New("disk write failed")))))
	require.False(t, nativeHistoryFaultConfined(nil))
	require.Nil(t, nativeWindowStoreStep("retain history", nil))
}

// The production hold never returns: the held save's native write cannot
// follow while the node stops (the goroutine ends with the process).
func TestClaudeExt4Entry326HoldNeverReturns(t *testing.T) {
	returned := make(chan struct{})
	go func() {
		parkUntilStop()
		close(returned)
	}()
	select {
	case <-returned:
		t.Fatal("the hold returned")
	case <-time.After(50 * time.Millisecond):
	}
}
