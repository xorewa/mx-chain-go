package processing

import (
	"bytes"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/vm"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

func claudeExt4CaptureLog(t *testing.T, run func()) string {
	t.Helper()
	lines := &bytes.Buffer{}
	previous := log.GetLevel()
	log.SetLevel(logger.LogInfo)
	require.NoError(t, logger.AddLogObserver(lines, &logger.PlainFormatter{}))
	run()
	require.NoError(t, logger.RemoveLogObserver(lines))
	log.SetLevel(previous)
	return lines.String()
}

// Entry 323: the first native-window fault is logged where it occurs with
// the failing operation and step, the underlying error, the node role and
// the shard, epoch, round and nonce of the processed header; later faults of
// the same lifetime are not logged again, and the revocation still happens.
func TestClaudeExt4FirstNativeWindowFaultIsLoggedOnceWithContext(t *testing.T) {
	n, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	defer n.close()
	n.e.nodeType = &nodeTypeProviderMock.NodeTypeProviderStub{GetTypeCalled: func() core.NodeType { return core.NodeTypeValidator }}
	h := claudeExt4Shard(t, 1, 644)
	n.observe(dataRetriever.BlockHeaderUnit, h.header, h.hash, h.raw)
	// A genuine conflict: a second execution result for the same header.
	first := claudeExt4Result(t, h, 1)
	require.NoError(t, n.e.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, h.header, h.hash, first, nil, nil))
	pinErr := n.e.PinNativeWindowRecord(dataRetriever.ExecutionResultsUnit, h.header, h.hash, claudeExt4Result(t, h, 2), nil, nil)
	require.ErrorIs(t, pinErr, errNativeWindowConflict)
	require.Equal(t, "retain history", nativeWindowSteps(pinErr))
	fault := &process.DRWANativeWindowFault{Operation: "pin ExecutionResultsUnit", SelfShard: 1, HeaderShard: 1,
		Epoch: 7, Round: 645, Nonce: 644, Err: pinErr}
	out := claudeExt4CaptureLog(t, func() { n.e.RecordNativeWindowFault(fault) })
	require.Equal(t, 1, strings.Count(out, "DRWA native window fault"), out)
	for _, field := range []string{
		"operation = pin ExecutionResultsUnit", "role = validator", "shard = 1", "header shard = 1",
		"epoch = 7", "round = 645", "nonce = 644", "step = retain history", errNativeWindowConflict.Error(),
	} {
		require.Contains(t, out, field)
	}
	require.ErrorIs(t, n.e.windowFault, errNativeWindowConflict)
	require.True(t, n.e.windowRevoked)
	witness, err := n.e.windowStore.db.Get(nativeWindowContinuityKey, nil)
	require.NoError(t, err)
	require.Empty(t, witness)

	again := claudeExt4CaptureLog(t, func() {
		n.e.RecordNativeWindowFault(&process.DRWANativeWindowFault{Operation: "advance settled window", Err: vm.ErrDRWAExecution})
	})
	require.NotContains(t, again, "DRWA native window fault")
}

// A fault without a captured context (a detached caller) is still logged
// once, naming what is unknown instead of inventing coordinates.
func TestClaudeExt4UnidentifiedFaultLogsUnknownContext(t *testing.T) {
	n, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	defer n.close()
	out := claudeExt4CaptureLog(t, func() { n.e.RecordNativeWindowFault(vm.ErrDRWAExecution) })
	for _, field := range []string{"operation = unidentified", "step = unnamed", "role = unknown", "shard = unknown", "nonce = unknown", vm.ErrDRWAExecution.Error()} {
		require.Contains(t, out, field)
	}
	n.e.windowFault = nil
	out = claudeExt4CaptureLog(t, func() {
		n.e.RecordNativeWindowFault(&process.DRWANativeWindowFault{Operation: "pin ProofsUnit"})
	})
	require.Contains(t, out, "error = <nil>")
}

func TestClaudeExt4NativeWindowStepsKeepRefusalText(t *testing.T) {
	inner := nativeWindowStep("reconcile registry", errNativeWindowConflict)
	outer := nativeWindowStep("advance frontier", inner)
	require.Equal(t, errNativeWindowConflict.Error(), outer.Error())
	require.ErrorIs(t, outer, errNativeWindowConflict)
	require.Equal(t, "advance frontier / reconcile registry", nativeWindowSteps(outer))
	require.Nil(t, nativeWindowStep("advance frontier", nil))
	require.Equal(t, "unnamed", nativeWindowSteps(errNativeWindowConflict))
}
