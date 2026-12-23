package executionManager_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

func TestExecutionManager_RestoreConfirmedExecutionResults(t *testing.T) {
	t.Parallel()

	t.Run("delegates to the tracker", func(t *testing.T) {
		t.Parallel()

		expectedErr := errors.New("expected error")
		header := &block.HeaderV3{Nonce: 7}
		var received data.HeaderHandler
		args := createMockArgs()
		args.ExecutionResultsTracker = &processMocks.ExecutionTrackerStub{
			RestoreConfirmedExecutionResultsCalled: func(h data.HeaderHandler) (bool, error) {
				received = h
				return true, expectedErr
			},
		}
		em, err := executionManager.NewExecutionManager(args)
		require.NoError(t, err)

		restored, err := em.RestoreConfirmedExecutionResults(header)
		require.Equal(t, expectedErr, err)
		require.True(t, restored)
		require.Equal(t, header, received)
	})

	t.Run("closed manager", func(t *testing.T) {
		t.Parallel()

		args := createMockArgs()
		args.ExecutionResultsTracker = &processMocks.ExecutionTrackerStub{
			RestoreConfirmedExecutionResultsCalled: func(_ data.HeaderHandler) (bool, error) {
				require.Fail(t, "a closed manager must not change the tracker")
				return false, nil
			},
		}
		em, err := executionManager.NewExecutionManager(args)
		require.NoError(t, err)
		require.NoError(t, em.SetHeadersExecutor(&processMocks.HeadersExecutorMock{}))
		require.NoError(t, em.Close())

		restored, err := em.RestoreConfirmedExecutionResults(&block.HeaderV3{Nonce: 7})
		require.ErrorIs(t, err, process.ErrProcessClosed)
		require.False(t, restored)
	})
}
