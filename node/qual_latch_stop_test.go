package node

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/testscommon/api"
)

// LATCH finding 2. The existing stop path: a queued DRWA stop ends the node
// run (waitForSignal returns stop), like every other internal stop reason;
// a queued shuffle-out restarts the component cycle, whose readiness check
// (installDRWAStartupSets) runs before any processing component.
func TestQualLatchQueuedDRWAStopEndsTheNodeRun(t *testing.T) {
	stops := make(chan endProcess.ArgEndProcess, 1)
	stops <- endProcess.ArgEndProcess{Reason: common.DRWAExecutionFailure, Description: "DRWA epoch sets unavailable"}
	n, err := NewNode()
	require.NoError(t, err)
	var closes atomic.Int32
	closer := &mock.CloserStub{CloseCalled: func() error { closes.Add(1); return nil }}
	http := &api.UpgradeableHttpServerHandlerStub{CloseCalled: closer.Close}
	closing := &atomic.Bool{}
	next := waitForSignal(nil, stops, closer, closer, http, n, 0, closing, 0, closer, closer)
	require.Equal(t, nextOperationShouldStop, next)
	require.True(t, closing.Load())
	require.Positive(t, closes.Load())
}
