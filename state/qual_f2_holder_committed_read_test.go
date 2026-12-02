package state_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	storageFactory "github.com/multiversx/mx-chain-storage-go/factory"
	"github.com/stretchr/testify/require"
)

// These are storage-component tests, not an admitted holder proof provider.
// A legacy header is constructed solely from a known fixture's completed
// Commit. There is no external root input, network header, real consensus
// finality, genesis/retention admission or positive holder writer here.
func f2OpenCommittedReadFixture(t *testing.T, path string) (*state.AccountsDB, func()) {
	t.Helper()
	disk, err := storageunit.NewDB(storageFactory.ArgDB{
		DBType: storageunit.LvlDBSerial, Path: path,
		BatchDelaySeconds: 1, MaxBatchSize: 10, MaxOpenFiles: 10,
	})
	require.NoError(t, err)
	args := createMockAccountsDBArgs()
	args.Hasher = blake2b.NewBlake2b()
	args.Marshaller = &marshal.GogoProtoMarshalizer{}
	storageArgs := testStorage.GetStorageManagerArgs()
	storageArgs.MainStorer, storageArgs.Marshalizer, storageArgs.Hasher = disk, args.Marshaller, args.Hasher
	manager, err := trie.NewTrieStorageManager(storageArgs)
	require.NoError(t, err)
	flags := &enableEpochsHandlerMock.EnableEpochsHandlerStub{}
	args.Trie, err = trie.NewTrie(manager, args.Marshaller, args.Hasher, flags, 5)
	require.NoError(t, err)
	args.AccountFactory, err = factory.NewAccountCreator(factory.ArgsAccountCreator{
		Hasher: args.Hasher, Marshaller: args.Marshaller, EnableEpochsHandler: flags,
		StateAccessesCollector: args.StateAccessesCollector,
	})
	require.NoError(t, err)
	snapshotArgs := getDefaultSnapshotManagerArgs()
	snapshotArgs.ProcessingMode = common.ImportDb
	snapshotArgs.AccountFactory, snapshotArgs.Marshaller = args.AccountFactory, args.Marshaller
	args.SnapshotsManager, err = state.NewSnapshotsManager(snapshotArgs)
	require.NoError(t, err)
	db, err := state.NewAccountsDB(args)
	require.NoError(t, err)
	closeState := func() {
		if !manager.IsClosed() {
			require.NoError(t, db.Close())
			require.NoError(t, manager.Close())
		}
	}
	t.Cleanup(closeState)
	return db, closeState
}

func f2FixtureCommitHeader(t *testing.T, db *state.AccountsDB) data.ChainHandler {
	t.Helper()
	root, err := db.Commit()
	require.NoError(t, err)
	h := &block.Header{Nonce: 1, ShardID: 0, RootHash: root}
	hash, err := core.CalculateHash(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), h)
	require.NoError(t, err)
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(h, root))
	chain.SetCurrentBlockHeaderHash(hash)
	chain.SetFinalBlockInfo(h.Nonce, hash, root)
	return chain
}

// Read the exact fixture inventory using the existing native read boundary.
// No production API or proof/authorization result is introduced by this test.
func f2FixtureSystemTrie(t *testing.T, db *state.AccountsDB, chain data.ChainHandler) common.Trie {
	t.Helper()
	header, headerHash := chain.GetCurrentBlockHeaderAndHash()
	nonce, finalHash, root := chain.GetFinalBlockInfo()
	require.NotNil(t, header)
	require.Equal(t, header.GetNonce(), nonce)
	require.Equal(t, headerHash, finalHash)
	wantHash, err := core.CalculateHash(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), header)
	require.NoError(t, err)
	require.Equal(t, wantHash, finalHash)
	require.Equal(t, header.GetRootHash(), root)
	main, err := db.GetTrie(root)
	require.NoError(t, err)
	openedRoot, err := main.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, openedRoot)
	raw, _, err := main.Get(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	var account accounts.UserAccountData
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(&account, raw))
	require.Equal(t, core.SystemAccountAddress, account.Address)
	require.Len(t, account.RootHash, blake2b.NewBlake2b().Size())
	child, err := main.Recreate(holders.NewDefaultRootHashesHolder(account.RootHash))
	require.NoError(t, err)
	childRoot, err := child.RootHash()
	require.NoError(t, err)
	require.Equal(t, account.RootHash, childRoot)
	viaDB, err := db.GetTrie(account.RootHash)
	require.NoError(t, err)
	viaDBRoot, err := viaDB.RootHash()
	require.NoError(t, err)
	require.Equal(t, childRoot, viaDBRoot)
	return child
}

func TestQualF2HolderCommittedReadFixture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "committed")
	db, closeDB := f2OpenCommittedReadFixture(t, path)
	present := []byte(core.ProtectedKeyPrefix + "DRWA@fixture@retained")
	missing := []byte(core.ProtectedKeyPrefix + "DRWA@fixture@not-written")
	value := []byte("synthetic storage fixture")
	a, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	u := a.(state.UserAccountHandler)
	require.NoError(t, u.SaveKeyValue(present, value))
	require.NoError(t, db.SaveAccount(u))
	chain := f2FixtureCommitHeader(t, db)

	// The known fixture inventory contains exactly the retained value, not a
	// holder decision. Raw leaf values include native data-trie metadata.
	read := func(db *state.AccountsDB) {
		rootBefore, err := db.RootHash()
		require.NoError(t, err)
		journalBefore := db.JournalLen()
		child := f2FixtureSystemTrie(t, db, chain)
		raw, _, err := child.Get(present)
		require.NoError(t, err)
		require.Equal(t, bytes.Join([][]byte{value, present, core.SystemAccountAddress}, nil), raw)
		raw, _, err = child.Get(missing)
		require.NoError(t, err)
		require.Empty(t, raw)
		rootAfter, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, rootBefore, rootAfter)
		require.Equal(t, journalBefore, db.JournalLen())
	}
	read(db)

	// Committed reads do not observe an ordinary uncommitted journal update.
	a, err = db.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	u = a.(state.UserAccountHandler)
	require.NoError(t, u.SaveKeyValue(missing, []byte("journal fixture")))
	require.NoError(t, db.SaveAccount(u))
	require.Positive(t, db.JournalLen())
	read(db)
	require.NoError(t, db.RevertToSnapshot(0))
	read(db)

	// Cold reopen of the same disk; the fixture header is retained in the
	// harness, not reconstructed by a synthetic substitute for SP2-22/23.
	closeDB()
	reopened, _ := f2OpenCommittedReadFixture(t, path)
	_, _, root := chain.GetFinalBlockInfo()
	require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	require.Zero(t, reopened.JournalLen())
	read(reopened)

	// An unavailable disk is an error, never an absent logical record.
	other, _ := f2OpenCommittedReadFixture(t, filepath.Join(t.TempDir(), "other"))
	_, err = other.GetTrie(root)
	require.Error(t, err)
}

// Missing system account is not even an available data trie. In particular,
// the storage component must not be interpreted as a first-record proof.
func TestQualF2HolderCommittedReadMissingSystemAccount(t *testing.T) {
	db, _ := f2OpenCommittedReadFixture(t, filepath.Join(t.TempDir(), "committed"))
	address := bytes.Repeat([]byte{0x17}, len(core.SystemAccountAddress))
	require.NotEqual(t, core.SystemAccountAddress, address)
	account, err := db.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, db.SaveAccount(account))
	chain := f2FixtureCommitHeader(t, db)
	_, _, root := chain.GetFinalBlockInfo()
	main, err := db.GetTrie(root)
	require.NoError(t, err)
	raw, _, err := main.Get(core.SystemAccountAddress)
	require.NoError(t, err)
	require.Empty(t, raw)
	// No native system-account data root exists to reopen in this fixture.
	require.Zero(t, db.JournalLen())
}
