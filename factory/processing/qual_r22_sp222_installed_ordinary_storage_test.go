package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Supply the native writer records to the actual capability installed by the
// classified factory. Its registry index is genuinely empty at the retained
// account root; ordinary writes are not promoted to registration origins.
// The fork detector supplies labelled ordinary settled coordinates.
func TestQualR22SP222InstalledOrdinaryStorageTranscript(t *testing.T) {
	writerDir := t.TempDir()
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, accounts, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accounts)
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	// The default fixture mock reports a nonnil empty proof on a missing
	// lookup. Explicitly model a native cold pool lookup instead.
	pcf.data.(*factoryMock.DataComponentsMock).DataPool.(*dataMock.PoolsHolderStub).ProofsCalled = func() dataRetriever.ProofsPool {
		return &dataMock.ProofsPoolMock{GetProofCalled: func(uint32, []byte) (data.HeaderProofHandler, error) {
			return nil, storage.ErrKeyNotFound
		}}
	}
	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	mar, hasher := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	frontier := &block.HeaderV3{ShardID: 1, Nonce: 3, Round: 4, TimestampMs: 1101,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderNonce: 2, HeaderHash: hasher.Compute("ordinary fixture preceding result"), RootHash: root,
		}}}
	raw, err := mar.Marshal(frontier)
	require.NoError(t, err)
	frontierHash := hasher.Compute(string(raw))
	fork := &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) {
		return frontier.Nonce, frontierHash
	}}
	handler, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, fork)
	require.NoError(t, err)
	importer := handler.(*drwa.FinalityImport)
	registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.NoError(t, importer.BindRegistrySettlement(registry, pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens))
	source := importer.EvidenceRetention().(*drwaFinalityEvidence)
	owner := importer.NativeWindowRetention()
	require.Same(t, source, owner)
	require.EqualValues(t, 100, source.windowValidity)
	origins, err := source.registryOrigins(root)
	require.NoError(t, err)
	require.Empty(t, origins)

	plainDir := t.TempDir()
	plain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, plain.CloseAll()) })
	want := r22OrdinaryStorageTranscript(t, plainDir, plain, nil, nil)
	service := pcf.data.StorageService().(*dataRetriever.ChainStorer)
	readBack := func(r r22OrdinaryStorageRecord) {
		t.Helper()
		switch r.unit {
		case dataRetriever.BlockHeaderUnit, dataRetriever.MetaBlockUnit:
			h, err := source.Header(r.header.GetShardID(), r.hash)
			require.NoError(t, err)
			raw, err := mar.Marshal(h)
			require.NoError(t, err)
			require.Equal(t, r.raw, raw)
		case dataRetriever.ProofsUnit:
			proof, err := source.Proof(r.header.GetShardID(), r.hash)
			require.NoError(t, err)
			raw, err := mar.Marshal(proof)
			require.NoError(t, err)
			require.Equal(t, r.raw, raw)
		case dataRetriever.ExecutionResultsUnit:
			raw, err := source.ExecutionResult(r.hash, r.header.GetEpoch())
			require.NoError(t, err)
			require.Equal(t, r.raw, raw)
		default:
			t.Fatal("unexpected ordinary record unit")
		}
	}
	got := r22OrdinaryStorageTranscript(t, writerDir, service, func(r r22OrdinaryStorageRecord) {
		require.NoError(t, owner.PinNativeWindowRecord(r.unit, r.header, r.hash, r.raw, nil, nil))
		retained, err := source.retention.read(r.unit, r.header.GetEpoch(), r.hash)
		require.NoError(t, err)
		require.Equal(t, r.raw, retained)
	}, func() {
		for _, r := range r22OrdinaryStorageRecords(t) {
			readBack(r)
		}
		require.NoError(t, owner.AdvanceNativeWindow(frontier, frontierHash))
		for _, r := range r22OrdinaryStorageRecords(t) {
			_, err := source.retention.read(r.unit, r.header.GetEpoch(), r.hash)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			// The ordinary reader falls back to the unchanged native writer.
			readBack(r)
			// A late writer outside the window must not manufacture a
			// registry origin at the already authenticated empty root.
			require.NoError(t, owner.PinNativeWindowRecord(r.unit, r.header, r.hash, r.raw, frontier, frontierHash))
			_, err = source.retention.read(r.unit, r.header.GetEpoch(), r.hash)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			readBack(r)
		}
		require.Empty(t, source.retention.entries)
	})
	require.Equal(t, want, got)
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, accounts.JournalLen())
	r22WriteOrdinaryStorageTranscript(t, got)
}
