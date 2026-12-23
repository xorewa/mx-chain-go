package executionTrack

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

func newResultForRestoreTest(nonce uint64) *block.ExecutionResult {
	return &block.ExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash:  []byte(fmt.Sprintf("hash%d", nonce)),
			HeaderNonce: nonce,
			RootHash:    []byte(fmt.Sprintf("root%d", nonce)),
		},
	}
}

// tracker with result 10 notarized and the results 11, 12 and 13 pending; consensus committed 11
func newTrackerForRestoreTest(t *testing.T) *executionResultsTracker {
	tracker := newExecutionResultsTrackerForTest()
	require.NoError(t, tracker.SetLastNotarizedResult(newResultForRestoreTest(10)))
	tracker.CleanOnConsensusReached([]byte("hash11"), &block.HeaderV3{Nonce: 11})
	for nonce := uint64(11); nonce <= 13; nonce++ {
		added, err := tracker.AddExecutionResult(newResultForRestoreTest(nonce))
		require.NoError(t, err)
		require.True(t, added)
	}

	return tracker
}

func headerConfirming(nonces ...uint64) *block.HeaderV3 {
	header := &block.HeaderV3{}
	for _, nonce := range nonces {
		header.ExecutionResults = append(header.ExecutionResults, newResultForRestoreTest(nonce))
	}

	return header
}

func requireTrackerState(t *testing.T, tracker *executionResultsTracker, lastNotarizedNonce uint64, pending ...uint64) {
	lastNotarized, err := tracker.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	require.Equal(t, lastNotarizedNonce, lastNotarized.GetHeaderNonce())

	results, err := tracker.GetPendingExecutionResults()
	require.NoError(t, err)
	nonces := make([]uint64, 0, len(results))
	for _, result := range results {
		nonces = append(nonces, result.GetHeaderNonce())
	}
	if len(pending) == 0 {
		require.Empty(t, nonces)
		return
	}
	require.Equal(t, pending, nonces)
}

func TestExecutionResultsTracker_RestoreConfirmedExecutionResults(t *testing.T) {
	t.Parallel()

	t.Run("nil header", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		restored, err := tracker.RestoreConfirmedExecutionResults(nil)
		require.ErrorIs(t, err, ErrNilHeaderHandler)
		require.False(t, restored)
	})

	t.Run("nothing confirmed", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		restored, err := tracker.RestoreConfirmedExecutionResults(headerConfirming(11))
		require.NoError(t, err)
		require.False(t, restored)
		requireTrackerState(t, tracker, 10, 11, 12, 13)
	})

	t.Run("header without execution results confirms nothing", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(&block.HeaderV3{}))
		restored, err := tracker.RestoreConfirmedExecutionResults(&block.HeaderV3{})
		require.NoError(t, err)
		require.False(t, restored)
		requireTrackerState(t, tracker, 10, 11, 12, 13)
	})

	t.Run("restores the confirmed results, the notarized result and the committed hashes", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11, 12)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
		requireTrackerState(t, tracker, 12, 13)
		require.NotContains(t, tracker.consensusCommittedHashes, uint64(11))

		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.True(t, restored)
		requireTrackerState(t, tracker, 10, 11, 12, 13)
		require.Equal(t, []byte("hash11"), tracker.consensusCommittedHashes[11])
		require.NotContains(t, tracker.consensusCommittedHashes, uint64(12))
		result, err := tracker.GetPendingExecutionResultByHash([]byte("hash12"))
		require.NoError(t, err)
		require.Equal(t, uint64(12), result.GetHeaderNonce())

		// a second revert of the same commit has nothing more to restore
		restored, err = tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.False(t, restored)
		requireTrackerState(t, tracker, 10, 11, 12, 13)

		// the retried commit confirms the same results again
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
		requireTrackerState(t, tracker, 12, 13)
	})

	t.Run("a committed hash recorded after the confirmation is kept", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
		tracker.consensusCommittedHashes[11] = []byte("other11")

		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.True(t, restored)
		require.Equal(t, []byte("other11"), tracker.consensusCommittedHashes[11])
	})

	t.Run("a result executed after the confirmation stays pending", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
		added, err := tracker.AddExecutionResult(newResultForRestoreTest(14))
		require.NoError(t, err)
		require.True(t, added)

		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.True(t, restored)
		requireTrackerState(t, tracker, 10, 11, 12, 13, 14)
	})

	t.Run("another header does not restore the confirmation", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11, 12)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))

		otherHash := headerConfirming(11, 12)
		otherHash.ExecutionResults[1].BaseExecutionResult.HeaderHash = []byte("fork12")
		fewer := headerConfirming(11)
		otherNonce := headerConfirming(11, 13)
		withNil := &block.HeaderV3{ExecutionResults: []*block.ExecutionResult{newResultForRestoreTest(11), nil}}
		for _, other := range []data.HeaderHandler{otherHash, fewer, otherNonce, withNil} {
			restored, err := tracker.RestoreConfirmedExecutionResults(other)
			require.NoError(t, err)
			require.False(t, restored)
			requireTrackerState(t, tracker, 12, 13)
		}

		// the record of the confirmation is kept for the header that made it
		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.True(t, restored)
		requireTrackerState(t, tracker, 10, 11, 12, 13)
	})

	t.Run("a later confirmation replaces the record", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		first := headerConfirming(11)
		second := headerConfirming(12)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(first))
		require.NoError(t, tracker.CleanConfirmedExecutionResults(second))

		restored, err := tracker.RestoreConfirmedExecutionResults(first)
		require.NoError(t, err)
		require.False(t, restored)
		requireTrackerState(t, tracker, 12, 13)

		restored, err = tracker.RestoreConfirmedExecutionResults(second)
		require.NoError(t, err)
		require.True(t, restored)
		requireTrackerState(t, tracker, 11, 12, 13)
	})

	// a commit of another header, or a second commit of the same header in flight together with the
	// first one, fails its confirmation: the record stays for the commit that made it
	t.Run("a failed confirmation keeps the record", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))

		mismatching := headerConfirming(12)
		mismatching.ExecutionResults[0].BaseExecutionResult.RootHash = []byte("different root")
		require.Error(t, tracker.CleanConfirmedExecutionResults(mismatching))
		// the mismatch dismissed the pending results from 12 on
		requireTrackerState(t, tracker, 11)

		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.True(t, restored)
		requireTrackerState(t, tracker, 10, 11)
	})

	t.Run("a second confirmation of the same header keeps the record", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
		// the results of the header are no longer pending: the duplicate confirmation fails
		require.Error(t, tracker.CleanConfirmedExecutionResults(header))

		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.True(t, restored)
		requireTrackerState(t, tracker, 10, 11)
	})

	t.Run("a confirmation that finds no pending result keeps the record", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11, 12, 13)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
		requireTrackerState(t, tracker, 13)
		require.Error(t, tracker.CleanConfirmedExecutionResults(headerConfirming(14)))

		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.True(t, restored)
		requireTrackerState(t, tracker, 10, 11, 12, 13)
	})

	resetters := map[string]func(tracker *executionResultsTracker){
		"SetLastNotarizedResult": func(tracker *executionResultsTracker) {
			_ = tracker.SetLastNotarizedResult(newResultForRestoreTest(11))
		},
		"Clean": func(tracker *executionResultsTracker) {
			tracker.Clean(newResultForRestoreTest(11))
		},
		"Rewind": func(tracker *executionResultsTracker) {
			tracker.Rewind(newResultForRestoreTest(11), 12)
		},
	}
	for name, reset := range resetters {
		reset := reset
		t.Run(name+" drops the record", func(t *testing.T) {
			t.Parallel()

			tracker := newTrackerForRestoreTest(t)
			header := headerConfirming(11)
			require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
			reset(tracker)

			restored, err := tracker.RestoreConfirmedExecutionResults(header)
			require.NoError(t, err)
			require.False(t, restored)
			lastNotarized, err := tracker.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, uint64(11), lastNotarized.GetHeaderNonce())
		})
	}

	t.Run("a notarized result changed outside the tracker methods is not overwritten", func(t *testing.T) {
		t.Parallel()

		tracker := newTrackerForRestoreTest(t)
		header := headerConfirming(11)
		require.NoError(t, tracker.CleanConfirmedExecutionResults(header))
		tracker.lastNotarizedResult = newResultForRestoreTest(12)

		restored, err := tracker.RestoreConfirmedExecutionResults(header)
		require.NoError(t, err)
		require.False(t, restored)
		require.Nil(t, tracker.lastConfirmed)
		lastNotarized, err := tracker.GetLastNotarizedExecutionResult()
		require.NoError(t, err)
		require.Equal(t, uint64(12), lastNotarized.GetHeaderNonce())
	})
}
