package block_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// The proposal commit entry owns two actual account tries. Ordinary fixture
// values are written before invoking the real native commit method; unrelated
// processor dependencies are the stock block package fixtures.
func TestQualR38SP221NativeProposalStateReadback(t *testing.T) {
	for _, name := range []string{"shard", "meta"} {
		t.Run(name, func(t *testing.T) {
			newStore := func(peer bool) state.AccountsAdapter {
				t.Helper()
				db := testscommon.NewMemDbMock()
				flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
				codec, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
				tr, err := trie.NewTrie(&storageManager.StorageManagerStub{
					GetCalled: db.Get, GetFromCurrentEpochCalled: db.Get, PutCalled: db.Put,
					GetStateStatsHandlerCalled: db.GetStateStatsHandler, GetIdentifierCalled: db.GetIdentifier,
				}, codec, hash, flags, 5)
				require.NoError(t, err)
				collector := stateDisabled.NewDisabledStateAccessesCollector()
				accountFactory, err := factory.NewAccountCreator(factory.ArgsAccountCreator{
					Hasher: hash, Marshaller: codec, EnableEpochsHandler: flags, StateAccessesCollector: collector,
				})
				require.NoError(t, err)
				args := state.ArgsAccountsDB{Trie: tr, Hasher: hash, Marshaller: codec, AccountFactory: accountFactory,
					StateAccessesCollector: collector, StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(),
					SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), AddressConverter: &testscommon.PubkeyConverterMock{}}
				var store state.AccountsAdapter
				if peer {
					args.AccountFactory = factory.NewPeerAccountCreator()
					store, err = state.NewPeerAccountsDB(args)
				} else {
					store, err = state.NewAccountsDB(args)
				}
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, store.Close()) })
				return store
			}
			user, peer := newStore(false), newStore(true)
			adapters := map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: user, state.PeerAccountsState: peer}
			var roots [][2][]byte
			observer := &r38NativeCommitObserver{committed: func(committed bool) {
				require.True(t, committed)
				var pair [2][]byte
				for i, store := range []state.AccountsAdapter{user, peer} {
					require.Zero(t, store.JournalLen())
					root, err := store.RootHash()
					require.NoError(t, err)
					pair[i] = bytes.Clone(root)
				}
				roots = append(roots, pair)
			}}
			var commit func(data.HeaderHandler, []byte) error
			if name == "shard" {
				args := CreateMockArguments(createComponentHolderMocks())
				args.AccountsDB, args.DRWAFinalityImport = adapters, observer
				processor, err := blproc.NewShardProcessor(args)
				require.NoError(t, err)
				commit = processor.CommitBlockProposalState
			} else {
				args := createMockMetaArguments(createMockComponentHolders())
				args.AccountsDB, args.DRWAFinalityImport = adapters, observer
				processor, err := blproc.NewMetaProcessor(args)
				require.NoError(t, err)
				commit = processor.CommitBlockProposalState
			}
			addr, validator := bytes.Repeat([]byte{0x24}, 32), bytes.Repeat([]byte{0x35}, 96)
			for i, amount := range []int64{12, 7, 5} {
				a, err := user.LoadAccount(addr)
				require.NoError(t, err)
				require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(amount)))
				require.NoError(t, user.SaveAccount(a))
				p, err := peer.LoadAccount(validator)
				require.NoError(t, err)
				p.(state.PeerAccountHandler).AddToAccumulatedFees(big.NewInt(amount * 2))
				require.NoError(t, peer.SaveAccount(p))
				var header data.HeaderHandler = &block.HeaderV3{Nonce: uint64(i + 1)}
				if name == "meta" {
					header = &block.MetaBlockV3{Nonce: uint64(i + 1)}
				}
				require.NoError(t, commit(header, []byte{byte(i + 1)}))
				require.Len(t, roots, i+1)
				if i > 0 {
					require.NotEqual(t, roots[i-1][0], roots[i][0])
					require.NotEqual(t, roots[i-1][1], roots[i][1])
				}
			}
			for _, i := range []int{0, 2, 1, 2} {
				require.NoError(t, user.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[i][0])))
				require.NoError(t, peer.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[i][1])))
				a, err := user.GetExistingAccount(addr)
				require.NoError(t, err)
				p, err := peer.GetExistingAccount(validator)
				require.NoError(t, err)
				expected := []int64{12, 19, 24}[i]
				require.Equal(t, big.NewInt(expected), a.(state.UserAccountHandler).GetBalance())
				require.Equal(t, big.NewInt(expected*2), p.(state.PeerAccountHandler).GetAccumulatedFees())
				for j, store := range []state.AccountsAdapter{user, peer} {
					root, err := store.RootHash()
					require.NoError(t, err)
					require.Equal(t, roots[i][j], root)
					require.Zero(t, store.JournalLen())
				}
			}
		})
	}
}
