package processing

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

type r22ShardResultTracker interface {
	GetPendingExecutionResults() ([]data.BaseExecutionResultHandler, error)
	GetLastNotarizedExecutionResult() (data.BaseExecutionResultHandler, error)
}

// Ordinary shard native availability and lifecycle only. The same installed
// ordinary proposal fixture executes, commits and carries the result. No
// prospective result, authenticated receipt or protected admission is made.
func TestQualR22SP222ShardNativeExecutionEligibility(t *testing.T) {
	for _, epoch := range []uint32{11, 12} {
		for _, saturated := range []bool{false, true} {
			t.Run(fmt.Sprintf("epoch-%d/saturated-%t", epoch, saturated), func(t *testing.T) {
				_, life := r22JoinShardRunLifecycle(t, true, saturated, false, true, false, nil, true, epoch)
				require.NotEqual(t, life.BeforeRoot, life.AfterRoot)
				require.Equal(t, life.Result, life.PublishedResult)
				require.Zero(t, life.AfterJournal)
			})
		}
	}
}

func r22AssertShardResultUnpublished(t *testing.T, accounts state.AccountsAdapter, source *drwaFinalityEvidence,
	tracker r22ShardResultTracker, origin data.HeaderHandler, hash, wantRoot []byte, wantJournal int,
	last data.BaseExecutionResultHandler) {
	t.Helper()
	before, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, wantRoot, before)
	require.Equal(t, wantJournal, accounts.JournalLen())
	retentionBefore, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	retentionBefore = bytes.Clone(retentionBefore)
	encode := func(v interface{}) []byte {
		t.Helper()
		value, e := source.marshaller.Marshal(v)
		require.NoError(t, e)
		return value
	}
	pending, err := tracker.GetPendingExecutionResults()
	require.NoError(t, err)
	require.Empty(t, pending)
	confirmed, err := tracker.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	require.Equal(t, encode(last), encode(confirmed))
	writer, err := source.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	stored, err := writer.GetFromEpoch(hash, origin.GetEpoch())
	require.True(t, storage.IsNotFoundInStorageErr(err), "%v", err)
	require.Empty(t, stored)
	retained, err := source.retention.read(dataRetriever.ExecutionResultsUnit, origin.GetEpoch(), hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Empty(t, retained)
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, wantJournal, accounts.JournalLen())
	retentionAfter, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, retentionBefore, retentionAfter)
}
