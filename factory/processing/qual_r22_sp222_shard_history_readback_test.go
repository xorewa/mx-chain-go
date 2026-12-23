package processing

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

type r22ShardHistoryObserver func(*testing.T, state.AccountsAdapter, *drwaFinalityEvidence,
	data.HeaderHandler, []byte, data.HeaderHandler, []byte, []byte, r22JoinShardLifecycle, bool)

// Labelled in-process ordinary history data composition. This test exercises
// the real installed history reader with the native producer's ordinary
// header/index/result bytes. It establishes neither authentic consensus
// finality nor any protected admission or deployed genesis authority.
func TestQualR22SP222ShardNativeHistoryReadback(t *testing.T) {
	for _, epoch := range []uint32{11, 12} {
		for _, saturated := range []bool{false, true} {
			t.Run(fmt.Sprintf("epoch-%d/saturated-%t", epoch, saturated), func(t *testing.T) {
				var observed []bool
				observe := func(t *testing.T, accounts state.AccountsAdapter, source *drwaFinalityEvidence,
					origin data.HeaderHandler, originHash []byte, carrier data.HeaderHandler, carrierHash, committed []byte,
					life r22JoinShardLifecycle, afterPrune bool) {
					t.Helper()
					r22AssertShardNativeHistory(t, accounts, source, origin, originHash, carrier, carrierHash, committed, life, afterPrune)
					observed = append(observed, afterPrune)
				}
				_, life := r22JoinShardRunObserve(t, true, saturated, false, true, false, observe, epoch)
				require.Equal(t, []bool{false, true}, observed)
				require.Equal(t, life.ProcessedRoot, life.AfterRoot)
				require.Zero(t, life.AfterJournal)
			})
		}
	}
}

func r22AssertShardNativeHistory(t *testing.T, accounts state.AccountsAdapter, source *drwaFinalityEvidence,
	origin data.HeaderHandler, originHash []byte, carrier data.HeaderHandler, carrierHash, committed []byte,
	life r22JoinShardLifecycle, afterPrune bool) {
	t.Helper()
	history := source.history
	require.NotNil(t, history)
	require.Equal(t, uint32(0), history.shard)
	root, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, committed, root)
	journal := accounts.JournalLen()
	require.Zero(t, journal)
	retentionBefore, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	retentionBefore = bytes.Clone(retentionBefore)
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, e := source.marshaller.Marshal(v)
		require.NoError(t, e)
		return raw
	}
	require.Equal(t, life.PublishedHeader, encode(origin))
	require.Equal(t, life.CarryingHeader, encode(carrier))
	require.Equal(t, originHash, source.hasher.Compute(string(life.PublishedHeader)))
	require.Equal(t, carrierHash, source.hasher.Compute(string(life.CarryingHeader)))
	require.Equal(t, life.Result, life.PublishedResult)

	for _, order := range [][][]byte{{originHash, carrierHash}, {carrierHash, originHash}} {
		remaining := history.maxBytes
		headers := make(map[string]data.HeaderHandler)
		for _, hash := range order {
			header, e := source.canonicalStoredHeader(history, hash, &remaining, selectedHistoryRefusal)
			require.NoError(t, e)
			headers[string(hash)] = header
		}
		gotOrigin, gotCarrier := headers[string(originHash)], headers[string(carrierHash)]
		require.Equal(t, life.PublishedHeader, encode(gotOrigin))
		require.Equal(t, life.CarryingHeader, encode(gotCarrier))
		require.Equal(t, originHash, gotCarrier.GetPrevHash())
		require.NoError(t, history.validator.IsHeaderConstructionValid(gotCarrier, gotOrigin))
		require.Equal(t, history.maxBytes-len(life.PublishedHeader)-len(life.CarryingHeader)-len(originHash)-len(carrierHash), remaining)

		results := gotCarrier.GetExecutionResultsHandlers()
		require.Len(t, results, 1)
		require.Equal(t, life.PublishedResult, encode(results[0]))
		selectedRoot, e := source.selectedNativeOriginResultBudget(history, gotOrigin, originHash, results[0], &remaining)
		require.NoError(t, e)
		require.Equal(t, committed, selectedRoot)
		require.Equal(t, history.maxBytes-len(life.PublishedHeader)-len(life.CarryingHeader)-len(originHash)-len(carrierHash)-len(life.PublishedResult), remaining)
	}

	selected, work, err := source.selectedNativeHistoryParent(history, drwa.NativeInitialPlaneBinding{
		Shard: 0, Predecessor: originHash, Root: committed,
	})
	require.NoError(t, err)
	require.Equal(t, life.PublishedHeader, encode(selected))
	require.Equal(t, len(life.PublishedResult), work)

	// The real native prune notification expires the protected observer
	// window, not the independent ordinary header/index/result storage.
	// The same ordinary readback must work on either side of that event.
	for _, record := range []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{
		{dataRetriever.BlockHeaderUnit, life.PublishedHeader},
		{dataRetriever.ExecutionResultsUnit, life.PublishedResult},
	} {
		observed, e := source.retention.read(record.unit, origin.GetEpoch(), originHash)
		if afterPrune {
			require.ErrorIs(t, e, storage.ErrKeyNotFound)
			require.Empty(t, observed)
		} else {
			require.NoError(t, e)
			require.Equal(t, record.raw, observed)
		}
	}
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, accounts.JournalLen())
	retentionAfter, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, retentionBefore, retentionAfter)
}
