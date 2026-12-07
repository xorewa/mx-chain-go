package state_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/common/statistics"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/iteratorChannelsProvider"
	"github.com/multiversx/mx-chain-go/state/lastSnapshotMarker"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
)

// This native DB is only an isolated metadata source with memory storage.
// Fixture identifiers are not keys or participants in any consensus process.
func newOrdinaryPeerReadDB(t *testing.T, store *ordinaryAccountResourceStore) *state.PeerAccountsDB {
	t.Helper()
	hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	args := storage.GetStorageManagerArgs()
	args.MainStorer, args.Hasher, args.Marshalizer = store, hasher, codec
	manager, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	main, err := trie.NewTrie(manager, codec, hasher, flags, 5)
	require.NoError(t, err)
	creator := factory.NewPeerAccountCreator()
	collector := &stateMock.StateAccessesCollectorStub{}
	converter := &testscommon.PubkeyConverterMock{}
	snapshots, err := state.NewSnapshotsManager(state.ArgsNewSnapshotsManager{
		ProcessingMode: common.Normal, Marshaller: codec, AddressConverter: converter,
		ProcessStatusHandler: &testscommon.ProcessStatusHandlerStub{}, StateMetrics: &stateMock.StateMetricsStub{},
		AccountFactory: creator, ChannelsProvider: iteratorChannelsProvider.NewUserStateIteratorChannelsProvider(),
		LastSnapshotMarker: lastSnapshotMarker.NewLastSnapshotMarker(), StateStatsHandler: statistics.NewStateStatistics(),
	})
	require.NoError(t, err)
	db, err := state.NewPeerAccountsDB(state.ArgsAccountsDB{
		Trie: main, Hasher: hasher, Marshaller: codec, AccountFactory: creator,
		StoragePruningManager: disabled.NewDisabledStoragePruningManager(), AddressConverter: converter,
		SnapshotsManager: snapshots, StateAccessesCollector: collector,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

// Verify the ordinary public peer-read helper against an actual local source,
// including the in-memory result for an absent fixture record. The new
// record is saved only by the separate fixture setup, never by the helper.
func TestQualF1OrdinaryNativePeerReadSource(t *testing.T) {
	store := &ordinaryAccountResourceStore{SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock()}
	writer := newOrdinaryPeerReadDB(t, store)
	address := bytes.Repeat([]byte{0x6a}, 96)
	other := bytes.Repeat([]byte{0x6b}, 96)
	initialRoot, err := writer.RootHash()
	require.NoError(t, err)

	_ = store.observe()
	peer, isNew, err := state.GetPeerAccountAndReturnIfNew(writer, address)
	require.NoError(t, err)
	require.True(t, isNew)
	require.Equal(t, address, peer.AddressBytes())
	require.Zero(t, peer.GetNonce())
	require.Zero(t, peer.GetAccumulatedFees().Sign())
	unchanged, err := writer.RootHash()
	require.NoError(t, err)
	require.Equal(t, initialRoot, unchanged)
	require.Zero(t, writer.JournalLen())
	require.Zero(t, store.observe().Puts)
	absent, err := writer.GetExistingAccount(address)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	require.Nil(t, absent)

	// Produce the separate local fixture metadata source.
	peer.IncreaseNonce(3)
	peer.AddToAccumulatedFees(big.NewInt(17))
	require.NoError(t, writer.SaveAccount(peer))
	root, err := writer.Commit()
	require.NoError(t, err)
	require.NotEqual(t, initialRoot, root)
	require.Zero(t, writer.JournalLen())

	reader := newOrdinaryPeerReadDB(t, store)
	require.NoError(t, reader.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	_ = store.observe()
	for i := 0; i < 2; i++ {
		found, isNew, err := state.GetPeerAccountAndReturnIfNew(reader, address)
		require.NoError(t, err)
		require.False(t, isNew)
		require.Equal(t, address, found.AddressBytes())
		require.Equal(t, uint64(3), found.GetNonce())
		require.Equal(t, big.NewInt(17), found.GetAccumulatedFees())
	}
	unrecorded, isNew, err := state.GetPeerAccountAndReturnIfNew(reader, other)
	require.NoError(t, err)
	require.True(t, isNew)
	require.Equal(t, other, unrecorded.AddressBytes())
	require.Zero(t, unrecorded.GetNonce())
	require.Zero(t, unrecorded.GetAccumulatedFees().Sign())

	tries, err := reader.RecreateAllTries(root)
	require.NoError(t, err)
	require.Len(t, tries, 1)
	require.Contains(t, tries, string(root))
	actual, err := tries[string(root)].RootHash()
	require.NoError(t, err)
	require.Equal(t, root, actual)
	actual, err = reader.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, actual)
	require.Zero(t, reader.JournalLen())
	require.Zero(t, store.observe().Puts)
}
