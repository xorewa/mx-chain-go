package block_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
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

// The native non-epoch commit loop at the approved baseline commits each
// store once, then returns nil. Compare independent native store pairs with
// the current ordinary proposal entry, including its absent DRWA owner.
func TestQualSP218Q14OrdinaryProposalCommitStateEquivalence(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	newStore := func(t *testing.T, peer bool) state.AccountsAdapter {
		t.Helper()
		db := testscommon.NewMemDbMock()
		flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
		hash := blake2b.NewBlake2b()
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
	for _, chain := range []string{"shard", "meta"} {
		t.Run(chain, func(t *testing.T) {
			makePair := func() [2]state.AccountsAdapter {
				return [2]state.AccountsAdapter{newStore(t, false), newStore(t, true)}
			}
			stock, current := makePair(), makePair()
			adapters := map[state.AccountsDbIdentifier]state.AccountsAdapter{
				state.UserAccountsState: current[0], state.PeerAccountsState: current[1],
			}
			var processor process.BlockProcessor
			var err error
			if chain == "shard" {
				args := CreateMockArguments(createComponentHolderMocks())
				args.AccountsDB = adapters
				processor, err = blproc.NewShardProcessor(args)
			} else {
				args := createMockMetaArguments(createMockComponentHolders())
				args.AccountsDB = adapters
				processor, err = blproc.NewMetaProcessor(args)
			}
			require.NoError(t, err)
			userAddr, peerAddr := bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x27}, 96)
			for i, amount := range []int64{11, 19, 3} {
				for _, pair := range [][2]state.AccountsAdapter{stock, current} {
					user, err := pair[0].LoadAccount(userAddr)
					require.NoError(t, err)
					require.NoError(t, user.(state.UserAccountHandler).AddToBalance(big.NewInt(amount)))
					require.NoError(t, pair[0].SaveAccount(user))
					peer, err := pair[1].LoadAccount(peerAddr)
					require.NoError(t, err)
					peer.(state.PeerAccountHandler).AddToAccumulatedFees(big.NewInt(amount * 2))
					require.NoError(t, pair[1].SaveAccount(peer))
				}
				var roots [2][]byte
				for j, store := range stock {
					roots[j], err = store.Commit()
					require.NoError(t, err)
				}
				var header data.HeaderHandler = &block.HeaderV3{Nonce: uint64(i + 1)}
				if chain == "meta" {
					header = &block.MetaBlockV3{Nonce: uint64(i + 1)}
				}
				require.NoError(t, processor.CommitBlockProposalState(header, []byte{byte(i + 1)}))
				for j, addr := range [][]byte{userAddr, peerAddr} {
					actual, err := current[j].RootHash()
					require.NoError(t, err)
					require.Equal(t, roots[j], actual)
					require.Zero(t, current[j].JournalLen())
					require.Zero(t, stock[j].JournalLen())
					expectedAccount, err := stock[j].GetExistingAccount(addr)
					require.NoError(t, err)
					actualAccount, err := current[j].GetExistingAccount(addr)
					require.NoError(t, err)
					expectedBytes, err := codec.Marshal(expectedAccount)
					require.NoError(t, err)
					actualBytes, err := codec.Marshal(actualAccount)
					require.NoError(t, err)
					require.Equal(t, expectedBytes, actualBytes)
				}
			}
		})
	}
}
