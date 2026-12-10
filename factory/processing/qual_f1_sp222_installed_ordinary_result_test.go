package processing

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Ordinary native writer bytes only, on the actual installed shard evidence
// owner. No protected reference, canonical finality or funded booking is
// asserted. The close/reopen is of the local native writer storer.
func TestQualSP222NativeCanonicalProvenanceInstalledOrdinaryReadback(t *testing.T) {
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	records, retainedBytes, newRecords := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecords)
	pcf, accounts, settled := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accounts)
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
	require.NoError(t, err)
	require.Same(t, owner, pcf.drwaFinalityImport)
	source := owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
	require.NotNil(t, source.retention)
	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	mar, hash := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	const epoch = uint32(3)
	header := &block.HeaderV3{ShardID: 1, Epoch: epoch, Nonce: 13, Round: 19, LastExecutionResult: &block.ExecutionResultInfo{}}
	headerRaw, err := mar.Marshal(header)
	require.NoError(t, err)
	origin := hash.Compute(string(headerRaw))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: origin, HeaderEpoch: epoch, HeaderNonce: 13, HeaderRound: 19, RootHash: root, GasUsed: 31,
	}, AccumulatedFees: big.NewInt(41), DeveloperFees: big.NewInt(3)}
	raw, err := mar.Marshal(result)
	require.NoError(t, err)
	dir := t.TempDir()
	writer, _ := qualEvidenceNativeStorer(t, dir, dataRetriever.ExecutionResultsUnit, epoch)
	service := pcf.data.StorageService()
	unchanged := func() {
		t.Helper()
		current, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, current)
		require.Equal(t, journal, accounts.JournalLen())
		require.Empty(t, source.retention.entries)
	}
	read := func() {
		t.Helper()
		got, err := source.ExecutionResult(origin, epoch)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		decoded := &block.ExecutionResult{}
		require.NoError(t, mar.Unmarshal(decoded, got))
		require.Equal(t, result, decoded)
		unchanged()
	}
	// The consumer-facing exact writer observation uses the same installed
	// reader and persisted ordinary bytes. This snapshot is an observation
	// input only; it neither registers an ACK nor creates an authority.
	observed := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.ExecutionResultsUnit, Shard: 1,
		Epoch: epoch, Hash: origin, Record: raw}
	got, err := source.readRegistrationApplicationWriterResult(observed)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, got)
	unchanged()
	service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
	require.NoError(t, writer.PutInEpoch(origin, raw, epoch))
	read()
	got, err = source.readRegistrationApplicationWriterResult(observed)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	unchanged()
	require.NoError(t, writer.Close())
	writer, _ = qualEvidenceNativeStorer(t, dir, dataRetriever.ExecutionResultsUnit, epoch)
	service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
	read()
	got, err = source.readRegistrationApplicationWriterResult(observed)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	unchanged()
}
