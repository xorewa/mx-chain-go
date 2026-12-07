package accounts_test

import (
	"bytes"
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/common/statistics"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/iteratorChannelsProvider"
	"github.com/multiversx/mx-chain-go/state/lastSnapshotMarker"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/storage"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/trie"
)

// The fixture uses actual account factories, DB, trie, hash and codec; only
// the storage and nonessential observability dependencies are test-memory
// fixtures. No network, consensus, contracts or protected records are used.
func newOrdinaryAccountReadbackDB(t *testing.T, peer, balanced bool) state.AccountsAdapter {
	t.Helper()
	hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixDataTrieLeafValidationFlag)
	if balanced {
		flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	}
	collector := &stateMock.StateAccessesCollectorStub{}
	storageArgs := storage.GetStorageManagerArgs()
	storageArgs.Hasher, storageArgs.Marshalizer = hasher, codec
	manager, err := trie.NewTrieStorageManager(storageArgs)
	require.NoError(t, err)
	main, err := trie.NewTrie(manager, codec, hasher, flags, 5)
	require.NoError(t, err)
	creator := factory.NewPeerAccountCreator()
	if !peer {
		creator, err = factory.NewAccountCreator(factory.ArgsAccountCreator{
			Hasher: hasher, Marshaller: codec, EnableEpochsHandler: flags, StateAccessesCollector: collector,
		})
		require.NoError(t, err)
	}
	converter := &testscommon.PubkeyConverterMock{}
	snapshots, err := state.NewSnapshotsManager(state.ArgsNewSnapshotsManager{
		ProcessingMode: common.Normal, Marshaller: codec, AddressConverter: converter,
		ProcessStatusHandler: &testscommon.ProcessStatusHandlerStub{}, StateMetrics: &stateMock.StateMetricsStub{},
		AccountFactory: creator, ChannelsProvider: iteratorChannelsProvider.NewUserStateIteratorChannelsProvider(),
		LastSnapshotMarker: lastSnapshotMarker.NewLastSnapshotMarker(), StateStatsHandler: statistics.NewStateStatistics(),
	})
	require.NoError(t, err)
	args := state.ArgsAccountsDB{
		Trie: main, Hasher: hasher, Marshaller: codec, AccountFactory: creator,
		StoragePruningManager: disabled.NewDisabledStoragePruningManager(), AddressConverter: converter,
		SnapshotsManager: snapshots, StateAccessesCollector: collector,
	}
	var db state.AccountsAdapter
	if peer {
		db, err = state.NewPeerAccountsDB(args)
	} else {
		db, err = state.NewAccountsDB(args)
	}
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

type ordinaryNativePendingReader interface {
	HasDirtyDataKey([]byte) (bool, bool)
}

func assertOrdinaryNativePending(t *testing.T, user state.UserAccountHandler, key []byte, expected bool) {
	t.Helper()
	reader, ok := user.(ordinaryNativePendingReader)
	require.True(t, ok)
	pending, supported := reader.HasDirtyDataKey(key)
	require.True(t, supported)
	require.Equal(t, expected, pending)
}

func TestQualF1OrdinaryUserAccountNativeReadback(t *testing.T) {
	for _, mode := range []struct {
		name     string
		balanced bool
	}{{"legacy", false}, {"balanced", true}} {
		t.Run(mode.name, func(t *testing.T) {
			db := newOrdinaryAccountReadbackDB(t, false, mode.balanced)
			address := bytes.Repeat([]byte{0x44}, 32)
			originalOwner := bytes.Repeat([]byte{0x55}, 32)
			nextOwner := bytes.Repeat([]byte{0x56}, 32)
			account, err := db.LoadAccount(address)
			require.NoError(t, err)
			user, ok := account.(state.UserAccountHandler)
			require.True(t, ok)
			user.SetUserName([]byte("notebook"))
			user.SetOwnerAddress(originalOwner)
			user.SetCodeMetadata([]byte{0, 0})
			require.False(t, user.IsGuarded())
			user.IncreaseNonce(3)
			require.NoError(t, user.AddToBalance(big.NewInt(100)))
			require.NoError(t, user.SubFromBalance(big.NewInt(20)))
			user.AddToDeveloperReward(big.NewInt(7))
			name, page := []byte("notebook/title"), []byte("notebook/page")
			require.NoError(t, user.SaveKeyValue(name, []byte("notes")))
			require.NoError(t, user.SaveKeyValue(page, []byte("example")))
			assertOrdinaryNativePending(t, user, name, true)
			assertOrdinaryNativePending(t, user, []byte("notebook/absent"), false)
			require.NoError(t, db.SaveAccount(user))
			assertOrdinaryNativePending(t, user, name, false)
			childRoot := bytes.Clone(user.GetRootHash())
			require.NotEmpty(t, childRoot)
			root, err := db.Commit()
			require.NoError(t, err)
			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			account, err = db.GetExistingAccount(address)
			require.NoError(t, err)
			user, ok = account.(state.UserAccountHandler)
			require.True(t, ok)
			require.Equal(t, address, user.AddressBytes())
			require.Equal(t, []byte("notebook"), user.GetUserName())
			require.Equal(t, originalOwner, user.GetOwnerAddress())
			require.Equal(t, uint64(3), user.GetNonce())
			require.Equal(t, big.NewInt(80), user.GetBalance())
			require.Equal(t, big.NewInt(7), user.GetDeveloperReward())
			require.Equal(t, childRoot, user.GetRootHash())
			require.False(t, user.IsGuarded())
			assertOrdinaryNativePending(t, user, page, false)
			value, _, err := user.RetrieveValue(name)
			require.NoError(t, err)
			require.Equal(t, []byte("notes"), value)
			available, ok := user.(interface{ IsDataTrieMigrated() (bool, error) })
			require.True(t, ok)
			migrated, err := available.IsDataTrieMigrated()
			require.NoError(t, err)
			require.True(t, migrated)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			leaves := &common.TrieIteratorChannels{
				LeavesChan: make(chan core.KeyValueHolder, 4), ErrChan: errChan.NewErrChanWrapper(),
			}
			require.NoError(t, user.GetAllLeaves(leaves, ctx))
			received := make(map[string]string)
			for leaf := range leaves.LeavesChan {
				_, seen := received[string(leaf.Key())]
				require.False(t, seen)
				received[string(leaf.Key())] = string(leaf.Value())
			}
			require.NoError(t, ctx.Err())
			require.NoError(t, leaves.ErrChan.ReadFromChanNonBlocking())
			require.Equal(t, map[string]string{string(name): "notes", string(page): "example"}, received)
			actualRoot, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, actualRoot)
			require.Zero(t, db.JournalLen())

			// Ordinary account configuration and reward bookkeeping using the
			// explicitly stored local fixture owner, without a transaction.
			require.NoError(t, user.ChangeOwnerAddress(originalOwner, nextOwner))
			reward, err := user.ClaimDeveloperRewards(nextOwner)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(7), reward)
			require.Zero(t, user.GetDeveloperReward().Sign())
			require.NoError(t, db.SaveAccount(user))
			secondRoot, err := db.Commit()
			require.NoError(t, err)
			require.NotEqual(t, root, secondRoot)
			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(secondRoot)))
			account, err = db.GetExistingAccount(address)
			require.NoError(t, err)
			user, ok = account.(state.UserAccountHandler)
			require.True(t, ok)
			require.Equal(t, nextOwner, user.GetOwnerAddress())
			require.Zero(t, user.GetDeveloperReward().Sign())
			require.Equal(t, big.NewInt(80), user.GetBalance())
			require.Equal(t, childRoot, user.GetRootHash())
			value, _, err = user.RetrieveValue(page)
			require.NoError(t, err)
			require.Equal(t, []byte("example"), value)
			require.Zero(t, db.JournalLen())
		})
	}
}

// Peer metadata is an isolated ordinary record in the native local peer DB;
// the fixture identity is not a real signer or participant in consensus.
func TestQualF1OrdinaryPeerAccountNativeReadback(t *testing.T) {
	db := newOrdinaryAccountReadbackDB(t, true, false)
	address := bytes.Repeat([]byte{0x4d}, 96)
	account, err := db.LoadAccount(address)
	require.NoError(t, err)
	peer, ok := account.(state.PeerAccountHandler)
	require.True(t, ok)
	rewardAddress := bytes.Repeat([]byte{0x52}, 32)
	require.NoError(t, peer.SetRewardAddress(rewardAddress))
	peer.SetListAndIndex(2, "waiting", 7, false)
	peer.SetListAndIndex(2, "eligible", 9, true)
	peer.SetPreviousList("waiting")
	peer.SetUnStakedEpoch(12)
	peer.SetConsecutiveProposerMisses(3)
	peer.SetTempRating(200)
	peer.IncreaseLeaderSuccessRate(4)
	peer.DecreaseLeaderSuccessRate(1)
	peer.IncreaseValidatorSuccessRate(5)
	peer.DecreaseValidatorSuccessRate(2)
	peer.IncreaseValidatorIgnoredSignaturesRate(3)
	peer.IncreaseNumSelectedInSuccessBlocks()
	peer.AddToAccumulatedFees(big.NewInt(14))
	peer.IncreaseNonce(6)
	require.NoError(t, db.SaveAccount(peer))
	firstRoot, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(firstRoot)))
	account, err = db.GetExistingAccount(address)
	require.NoError(t, err)
	peer, ok = account.(state.PeerAccountHandler)
	require.True(t, ok)
	require.Equal(t, address, peer.GetBLSPublicKey())
	require.Equal(t, rewardAddress, peer.GetRewardAddress())
	require.Equal(t, uint32(2), peer.GetShardId())
	require.Equal(t, "eligible", peer.GetList())
	require.Equal(t, "waiting", peer.GetPreviousList())
	require.Equal(t, uint32(9), peer.GetIndexInList())
	require.Equal(t, uint32(7), peer.GetPreviousIndexInList())
	require.Equal(t, uint32(12), peer.GetUnStakedEpoch())
	require.Equal(t, uint32(3), peer.GetConsecutiveProposerMisses())
	require.Equal(t, uint32(200), peer.GetTempRating())
	require.Equal(t, uint32(4), peer.GetLeaderSuccessRate().GetNumSuccess())
	require.Equal(t, uint32(1), peer.GetLeaderSuccessRate().GetNumFailure())
	require.Equal(t, uint32(5), peer.GetValidatorSuccessRate().GetNumSuccess())
	require.Equal(t, uint32(2), peer.GetValidatorSuccessRate().GetNumFailure())
	require.Equal(t, uint32(3), peer.GetValidatorIgnoredSignaturesRate())
	require.Equal(t, uint32(1), peer.GetNumSelectedInSuccessBlocks())
	require.Equal(t, big.NewInt(14), peer.GetAccumulatedFees())
	require.Equal(t, uint64(6), peer.GetNonce())

	peer.ResetAtNewEpoch()
	require.NoError(t, db.SaveAccount(peer))
	secondRoot, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, firstRoot, secondRoot)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(secondRoot)))
	account, err = db.GetExistingAccount(address)
	require.NoError(t, err)
	peer, ok = account.(state.PeerAccountHandler)
	require.True(t, ok)
	require.Equal(t, uint32(200), peer.GetRating())
	require.Equal(t, uint32(4), peer.GetTotalLeaderSuccessRate().GetNumSuccess())
	require.Equal(t, uint32(1), peer.GetTotalLeaderSuccessRate().GetNumFailure())
	require.Equal(t, uint32(5), peer.GetTotalValidatorSuccessRate().GetNumSuccess())
	require.Equal(t, uint32(2), peer.GetTotalValidatorSuccessRate().GetNumFailure())
	require.Equal(t, uint32(3), peer.GetTotalValidatorIgnoredSignaturesRate())
	require.Zero(t, peer.GetLeaderSuccessRate().GetNumSuccess())
	require.Zero(t, peer.GetLeaderSuccessRate().GetNumFailure())
	require.Zero(t, peer.GetValidatorSuccessRate().GetNumSuccess())
	require.Zero(t, peer.GetValidatorSuccessRate().GetNumFailure())
	require.Zero(t, peer.GetValidatorIgnoredSignaturesRate())
	require.Zero(t, peer.GetNumSelectedInSuccessBlocks())
	require.Zero(t, peer.GetAccumulatedFees().Sign())
	require.Equal(t, uint32(3), peer.GetConsecutiveProposerMisses())
	require.Equal(t, uint64(6), peer.GetNonce())
	currentRoot, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, secondRoot, currentRoot)
	require.Zero(t, db.JournalLen())
}

// A basic ordinary tracker can accept a normal write but does not implement
// the optional pending-write query. The two observations remain distinct.
func TestQualF1OrdinaryAccountPendingQueryUnavailable(t *testing.T) {
	key, value := []byte("notebook/title"), []byte("notes")
	calls := 0
	tracker := &trieMock.DataTrieTrackerStub{
		SaveKeyValueCalled: func(gotKey, gotValue []byte) error {
			calls++
			require.Equal(t, key, gotKey)
			require.Equal(t, value, gotValue)
			return nil
		},
	}
	user, err := accounts.NewUserAccount([]byte("ordinary notebook account"), tracker, &trieMock.TrieLeafParserStub{})
	require.NoError(t, err)
	require.NoError(t, user.SaveKeyValue(key, value))
	require.Equal(t, 1, calls)
	pending, supported := user.HasDirtyDataKey(key)
	require.False(t, pending)
	require.False(t, supported)
}
