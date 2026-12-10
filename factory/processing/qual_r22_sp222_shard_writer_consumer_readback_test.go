package processing

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// Local ordinary native producer/reader correspondence. The native writer
// genuinely executes and publishes the result; the comparison record below
// describes those actual bytes only. This does not make a registration
// reference, a protected receipt, or any authenticated admission.
func TestQualR22SP222ShardNativeWriterConsumerReadback(t *testing.T) {
	for _, epoch := range []uint32{11, 12} {
		for _, saturated := range []bool{false, true} {
			t.Run(fmt.Sprintf("epoch-%d/saturated-%t", epoch, saturated), func(t *testing.T) {
				var phases []bool
				observe := func(t *testing.T, accounts state.AccountsAdapter, source *drwaFinalityEvidence,
					origin data.HeaderHandler, originHash []byte, carrier data.HeaderHandler, carrierHash, committed []byte,
					life r22JoinShardLifecycle, afterPrune bool) {
					t.Helper()
					r22AssertShardWriterConsumerReadback(t, accounts, source, origin, originHash, carrier, carrierHash, committed, life, afterPrune)
					phases = append(phases, afterPrune)
				}
				_, life := r22JoinShardRunObserve(t, true, saturated, false, true, false, observe, epoch)
				require.Equal(t, []bool{false, true}, phases)
				require.Equal(t, life.Result, life.PublishedResult)
				require.NotEmpty(t, life.TxOrder)
			})
		}
	}
}

func r22AssertShardWriterConsumerReadback(t *testing.T, accounts state.AccountsAdapter, source *drwaFinalityEvidence,
	origin data.HeaderHandler, originHash []byte, carrier data.HeaderHandler, carrierHash, committed []byte,
	life r22JoinShardLifecycle, afterPrune bool) {
	t.Helper()
	before, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, committed, before)
	journal := accounts.JournalLen()
	require.Zero(t, journal)
	retentionBefore, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	retentionBefore = bytes.Clone(retentionBefore)

	// The expected result is from actual producer execution and the
	// independent native epoch writer, not from either reader under test.
	require.Equal(t, life.Result, life.PublishedResult)
	writer, err := source.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	persisted, err := writer.GetFromEpoch(originHash, origin.GetEpoch())
	require.NoError(t, err)
	require.Equal(t, life.PublishedResult, persisted)
	carried := carrier.GetExecutionResultsHandlers()
	require.Len(t, carried, 1)
	raw, err := source.marshaller.Marshal(carried[0])
	require.NoError(t, err)
	require.Equal(t, life.PublishedResult, raw)

	observation := drwa.RegistrationAckRecordSnapshot{
		Unit: dataRetriever.ExecutionResultsUnit, Shard: origin.GetShardID(),
		Epoch: origin.GetEpoch(), Hash: bytes.Clone(originHash), Record: bytes.Clone(raw),
	}
	// The consumer-facing result reader and the separate upstream-only
	// writer observation must agree both before and after observer expiry.
	readPublic := func() {
		t.Helper()
		got, e := source.ExecutionResult(originHash, origin.GetEpoch())
		require.NoError(t, e)
		require.Equal(t, persisted, got)
		decoded := &block.ExecutionResult{}
		require.NoError(t, source.marshaller.Unmarshal(decoded, got))
		require.Equal(t, originHash, decoded.GetHeaderHash())
		require.Equal(t, origin.GetNonce(), decoded.GetHeaderNonce())
		require.Equal(t, origin.GetRound(), decoded.GetHeaderRound())
		require.Equal(t, origin.GetEpoch(), decoded.GetHeaderEpoch())
		require.Equal(t, committed, decoded.GetRootHash())
	}
	readIndependent := func() {
		t.Helper()
		got, e := source.readRegistrationApplicationWriterResult(observation)
		require.NoError(t, e)
		require.Equal(t, persisted, got)
	}
	readPublic()
	readIndependent()
	readIndependent()
	readPublic()
	for _, h := range []struct{ hash, raw []byte }{
		{originHash, life.PublishedHeader}, {carrierHash, life.CarryingHeader},
	} {
		decoded, e := source.Header(origin.GetShardID(), h.hash)
		require.NoError(t, e)
		gotRaw, e := source.marshaller.Marshal(decoded)
		require.NoError(t, e)
		require.Equal(t, h.raw, gotRaw)
	}
	retained, err := source.retention.read(dataRetriever.ExecutionResultsUnit, origin.GetEpoch(), originHash)
	if afterPrune {
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.Empty(t, retained)
	} else {
		require.NoError(t, err)
		require.Equal(t, persisted, retained)
	}
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, accounts.JournalLen())
	retentionAfter, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, retentionBefore, retentionAfter)
}
