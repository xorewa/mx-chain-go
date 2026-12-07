package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Exercise the existing owning-shard writer join using native storage records.
// The LEG is a storage fixture, not an admitted registration or an ACK.
func TestQualR22RegistrationWriterLifecycle(t *testing.T) {
	dir := t.TempDir()
	mar := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	chain := dataRetriever.NewChainStorer()
	t.Cleanup(func() {
		if chain != nil {
			require.NoError(t, chain.CloseAll())
		}
	})
	pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	writer, _ := qualEvidenceNativeStorer(t, dir, dataRetriever.ExecutionResultsUnit, 0)
	chain.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
	source := &drwaFinalityEvidence{storage: chain, retention: pins, hasher: hasher, marshaller: mar}

	accounts := nativeHistoryTestAccounts(t, mar, hasher)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	root, err := accounts.Commit()
	require.NoError(t, err)
	makeRecords := func(nonce uint64) (drwa.RegistrationAckRecordSnapshot, drwa.RegistrationAckRecordSnapshot) {
		t.Helper()
		header := &block.HeaderV3{ShardID: 0, Nonce: nonce, Round: nonce, Epoch: 0,
			ChainID: []byte("native writer fixture"), LastExecutionResult: &block.ExecutionResultInfo{}}
		raw, marshalErr := mar.Marshal(header)
		require.NoError(t, marshalErr)
		key := hasher.Compute(string(raw))
		result, marshalErr := mar.Marshal(&block.ExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: key, HeaderNonce: nonce, HeaderRound: nonce, RootHash: root},
		})
		require.NoError(t, marshalErr)
		return drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Hash: key, Record: raw},
			drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Hash: key, Record: result}
	}
	header, result := makeRecords(1)
	_, later := makeRecords(2)
	ref := drwa.RegistrationAckReferenceSnapshot{
		Consumer: hasher.Compute("local writer LEG"), Token: []byte("fixture token"),
		Effect: hasher.Compute("fixture effect"), Outcome: hasher.Compute("fixture outcome"),
	}

	// A writer owner that has not finished opening its native storage
	// cannot publish any result, and an origin from a different owning
	// shard cannot be attributed to this reference.
	unbound := &drwaFinalityEvidence{retention: pins}
	_, err = unbound.readRegistrationApplicationWriterResult(result)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	otherShard := ref
	otherShard.Shard, otherShard.Leg = 1, 1
	_, err = source.registrationApplicationWriterRecord(otherShard, result)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)

	// Source selection precedes the durable writer publication.
	_, err = source.registrationApplicationWriterRecord(ref, result)
	require.Error(t, err)
	require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{header}))
	pendingJournal, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.NotEmpty(t, pendingJournal)
	_, err = source.registrationApplicationWriterRecord(ref, result)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)

	require.NoError(t, writer.PutInEpoch(result.Hash, result.Record, result.Epoch))
	writer.ClearCache()
	got, err := source.registrationApplicationWriterRecord(ref, result)
	require.NoError(t, err)
	require.Equal(t, result.Record, got)
	held, err := source.RegistrationAckSourceRecords(ref)
	require.NoError(t, err)
	require.Equal(t, []drwa.RegistrationAckRecordSnapshot{header}, held, "read alone does not change the retained workset")

	// New current native writer data is not the same as the retained origin.
	require.NoError(t, writer.PutInEpoch(later.Hash, later.Record, later.Epoch))
	_, err = source.registrationApplicationWriterRecord(ref, later)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)

	// After durable publication the exact retained writer record survives a
	// cold reopen independently of the original ordinary writer's cache.
	require.NoError(t, pins.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{header, result}))
	settledJournal, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Greater(t, len(settledJournal), len(pendingJournal))
	t.Logf("R22_NATIVE_JOURNAL_FIXTURE_MEASURE keyBytes=%d headerBytes=%d resultBytes=%d pendingValueBytes=%d settledValueBytes=%d",
		len(finalityRetentionKey), len(header.Record), len(result.Record), len(pendingJournal), len(settledJournal))
	require.NoError(t, chain.CloseAll())
	chain = nil
	chain = dataRetriever.NewChainStorer()
	pins, err = openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), false)
	require.NoError(t, err)
	source.storage, source.retention = chain, pins
	reopenedJournal, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, settledJournal, reopenedJournal)
	// The ordinary execution-result unit is intentionally not opened in
	// this retention-only reopen. It cannot serve a new writer read.
	_, err = source.readRegistrationApplicationWriterResult(result)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	got, err = source.registrationApplicationWriterRecord(ref, result)
	require.NoError(t, err)
	require.Equal(t, result.Record, got)
	held, err = source.RegistrationAckSourceRecords(ref)
	require.NoError(t, err)
	require.Equal(t, []drwa.RegistrationAckRecordSnapshot{header, result}, held)
}
