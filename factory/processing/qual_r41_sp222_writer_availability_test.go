package processing

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// An ordinary native writer and the retention journal are different sources.
// Retained data stays readable through its declared last consumer, but cannot
// replace independent writer availability. No registration or canonical
// outcome is asserted by this ordinary component fixture.
func TestQualR41SP222OrdinaryWriterAndRetentionLastUse(t *testing.T) {
	for _, tc := range []struct {
		shard, epoch uint32
		reverse      bool
	}{
		{0, 0, false}, {1, 0, false}, {2, 0, false},
		{0, 0, true}, {1, 0, true}, {2, 0, true},
		{0, 3, false}, {1, 3, false}, {2, 3, false},
		{0, 3, true}, {1, 3, true}, {2, 3, true},
	} {
		t.Run(fmt.Sprintf("shard_%d_epoch_%d_reverse_%t", tc.shard, tc.epoch, tc.reverse), func(t *testing.T) {
			qualR41OrdinaryWriterAndRetentionLastUse(t, tc.shard, tc.epoch, tc.reverse)
		})
	}
}

func qualR41OrdinaryWriterAndRetentionLastUse(t *testing.T, shard, originEpoch uint32, reverse bool) {
	t.Helper()
	const unit = dataRetriever.ExecutionResultsUnit
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	accounts := nativeHistoryTestAccounts(t, mar, hash)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	account, err := accounts.LoadAccount(bytes.Repeat([]byte{0x61}, 32))
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary"), []byte("persisted")))
	require.NoError(t, accounts.SaveAccount(account))
	root, err := accounts.Commit()
	require.NoError(t, err)
	header := &block.HeaderV3{ShardID: shard, Epoch: originEpoch, Nonce: 3, Round: 7,
		ChainID: []byte("ordinary retention fixture"), LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	digest := hash.Compute(string(headerRaw))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: digest, HeaderEpoch: originEpoch, HeaderNonce: header.Nonce, HeaderRound: header.Round, RootHash: root}}
	raw, err := mar.Marshal(result)
	require.NoError(t, err)
	ref := drwa.RegistrationAckRecordSnapshot{Unit: unit, Shard: shard, Epoch: originEpoch, Hash: digest, Record: raw}
	one, two := hash.Compute("ordinary first consumer"), hash.Compute("ordinary last consumer")
	dir := t.TempDir()
	service := dataRetriever.NewChainStorer()
	pins, err := openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	writer, handler := qualEvidenceNativeStorer(t, dir, unit, originEpoch)
	service.AddStorer(unit, writer)
	source := &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hash, retention: pins}
	require.NoError(t, writer.PutInEpoch(digest, raw, originEpoch))
	require.NoError(t, source.RetainNativeRecord(unit, shard, originEpoch, digest, raw, one, two))
	// Logical retained data and reference counts are observations of this
	// ordinary fixture, not a capacity booking or a tariff.
	t.Logf("ordinary retention specimen: raw_result_bytes=%d record_hash_bytes=%d named_consumers=2 logical_record_count=%d", len(raw), len(digest), len(pins.entries))
	require.Len(t, pins.entries, 1)
	independent, err := source.readRegistrationApplicationWriterResult(ref)
	require.NoError(t, err)
	require.Equal(t, raw, independent)
	for ep := originEpoch + 1; ep <= originEpoch+4; ep++ {
		handler.EpochStartAction(&block.Header{Epoch: ep})
		next := filepath.Join(dir, unit.String(), fmt.Sprint(ep+1), "CURRENT")
		require.Eventually(t, func() bool { _, err := os.Stat(next); return err == nil }, 3*time.Second, 10*time.Millisecond)
	}
	writer.ClearCache()
	require.NoFileExists(t, filepath.Join(dir, unit.String(), fmt.Sprint(originEpoch), "CURRENT"))
	require.NoError(t, service.CloseAll())

	reopen := func() {
		t.Helper()
		service = dataRetriever.NewChainStorer()
		pins, err = openDRWAFinalityEvidenceRetention(service, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), false)
		require.NoError(t, err)
		writer, _ = qualEvidenceNativeStorer(t, dir, unit, originEpoch+4)
		service.AddStorer(unit, writer)
		source = &drwaFinalityEvidence{storage: service, marshaller: mar, hasher: hash, retention: pins}
	}
	unchanged := func() {
		t.Helper()
		actual, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, actual)
		require.Zero(t, accounts.JournalLen())
	}
	readRetainedOnly := func() {
		t.Helper()
		got, err := source.ExecutionResult(digest, originEpoch)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		require.Len(t, pins.entries, 1)
		independent, err := source.readRegistrationApplicationWriterResult(ref)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Nil(t, independent)
		unchanged()
	}
	if reverse {
		one, two = two, one
	}
	reopen()
	readRetainedOnly()
	require.NoError(t, source.ReleaseNativeRecord(unit, digest, one))
	require.NoError(t, service.CloseAll())
	reopen()
	readRetainedOnly()
	require.NoError(t, source.ReleaseNativeRecord(unit, digest, two))
	require.NoError(t, service.CloseAll())
	reopen()
	require.Empty(t, pins.entries)
	got, err := pins.read(unit, originEpoch, digest)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Empty(t, got)
	unchanged()
	independent, err = source.readRegistrationApplicationWriterResult(ref)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, independent)
	unchanged()
	// The native pruning storer's missing-epoch fallback is a formatted
	// error, not an errors.Is sentinel. Preserve its exact upstream text
	// instead of fabricating an ErrorIs contract on ExecutionResult.
	got, err = source.ExecutionResult(digest, originEpoch)
	require.EqualError(t, err, fmt.Sprintf("key %x not found in %s", digest, unit.String()))
	require.True(t, storage.IsNotFoundInStorageErr(err))
	require.Empty(t, got)
	unchanged()
	require.NoError(t, service.CloseAll())
}
