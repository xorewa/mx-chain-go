package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Real factory, registry, importer, retained account trie and pin store.
// The fork detector's selected coordinates are labelled synthetic ordinary
// data, not admitted finality or a registered-origin proof.
func TestQualFresh19SP222RegistryRetentionInstalledOwner(t *testing.T) {
	// Use the same native hash for the real trie and factory owner's
	// detached authentication, and populate it with the existing genesis
	// writer before any registry or importer is constructed.
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, accounts, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accounts)
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	root, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	mar, hasher := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	encode := func(h interface{}) ([]byte, []byte) {
		t.Helper()
		raw, err := mar.Marshal(h)
		require.NoError(t, err)
		return raw, hasher.Compute(string(raw))
	}
	origin := &block.HeaderV3{ShardID: 1, Nonce: 1, Round: 1, Epoch: 12, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, hash := encode(origin)
	frontier := &block.HeaderV3{ShardID: 1, Nonce: 3, Round: 3, Epoch: 12, TimestampMs: 1101,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 2, HeaderHash: hasher.Compute("labelled ordinary preceding result"), RootHash: root}}}
	_, frontierHash := encode(frontier)
	selected, nonce := frontierHash, frontier.Nonce
	reads, invalidateAt := 0, 0
	fork := &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) {
		reads++
		if invalidateAt != 0 && reads >= invalidateAt {
			return 0, nil
		}
		return nonce, selected
	}}
	handler, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, fork)
	require.NoError(t, err)
	importer := handler.(*drwa.FinalityImport)
	source := importer.EvidenceRetention().(*drwaFinalityEvidence)
	require.Nil(t, source.registryOrigins)
	registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.NoError(t, importer.BindRegistrySettlement(registry, pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens))
	require.NotNil(t, source.registryOrigins)
	require.EqualValues(t, 100, source.windowValidity)
	checkAccounts := func() {
		t.Helper()
		now, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, now)
		require.Equal(t, journal, accounts.JournalLen())
	}
	got, err := source.registryOrigins(root)
	require.NoError(t, err)
	require.Empty(t, got, "actual empty registry in the selected root")
	checkAccounts()
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, origin, hash, raw, nil, nil))
	snapshot, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	checkUnchanged := func() {
		t.Helper()
		checkAccounts()
		got, err := source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.Equal(t, snapshot, got)
	}
	// The ordinary source with no retention owner remains unattached.
	ordinarySource := &drwaFinalityEvidence{}
	require.NoError(t, ordinarySource.BindRegistryOriginRetention(source.registryOrigins))
	require.Nil(t, ordinarySource.registryOrigins)
	require.ErrorIs(t, source.BindRegistryOriginRetention(source.registryOrigins), vm.ErrDRWAExecution)
	checkUnchanged()
	// Inject an unavailable durable store, then restore the same fixture.
	source.retention.failure = storage.ErrKeyNotFound
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, origin, hash, raw, nil, nil), vm.ErrDRWAExecution)
	checkUnchanged()
	source.retention.failure = nil
	oldMax := source.retention.maxEntries
	source.retention.maxEntries = len(source.retention.entries)
	proof, _ := encode(&block.HeaderProof{HeaderHash: hash, HeaderNonce: origin.Nonce, HeaderRound: origin.Round, HeaderEpoch: origin.Epoch, HeaderShardId: origin.ShardID})
	require.ErrorIs(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, origin, hash, proof, nil, nil), vm.ErrDRWAExecution)
	checkUnchanged()
	source.retention.maxEntries = oldMax
	require.ErrorIs(t, importer.BindRegistrySettlement(registry, pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens), drwa.ErrInvalidRegistryDelta)
	checkUnchanged()
	bad := *frontier
	bad.LastExecutionResult = &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
		HeaderNonce: 2, HeaderHash: hasher.Compute("labelled ordinary preceding result"), RootHash: hasher.Compute("unavailable root")}}
	_, badHash := encode(&bad)
	selected = badHash
	require.ErrorIs(t, source.AdvanceNativeWindow(&bad, badHash), vm.ErrDRWAExecution)
	checkUnchanged()
	selected = frontierHash
	foreign := *frontier
	foreign.ShardID = 0
	_, foreignHash := encode(&foreign)
	// Issue 05: the selected foreign header is a deterministic content refusal.
	err = source.AdvanceNativeWindow(&foreign, foreignHash)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	checkUnchanged()
	invalid := *frontier
	invalid.LastExecutionResult = &block.ExecutionResultInfo{}
	_, invalidHash := encode(&invalid)
	selected = invalidHash
	err = source.AdvanceNativeWindow(&invalid, invalidHash)
	require.ErrorIs(t, err, common.ErrNilBaseExecutionResult)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	checkUnchanged()
	selected = frontierHash
	invalidateAt = reads + 2
	require.ErrorIs(t, source.AdvanceNativeWindow(frontier, frontierHash), vm.ErrDRWAExecution)
	checkUnchanged()
	invalidateAt = 0
	source.retention.failure = storage.ErrKeyNotFound
	require.ErrorIs(t, source.AdvanceNativeWindow(frontier, frontierHash), vm.ErrDRWAExecution)
	checkUnchanged()
	source.retention.failure = nil
	oldBytes := source.retention.maxBytes
	source.retention.maxBytes = 1
	require.ErrorIs(t, source.AdvanceNativeWindow(frontier, frontierHash), vm.ErrDRWAExecution)
	checkUnchanged()
	source.retention.maxBytes = oldBytes
	require.NoError(t, source.AdvanceNativeWindow(frontier, frontierHash))
	checkAccounts()
	_, err = source.retention.read(dataRetriever.BlockHeaderUnit, origin.Epoch, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound, "the genuine empty registry releases an ordinary expired header")
	require.Empty(t, source.retention.entries)
}
