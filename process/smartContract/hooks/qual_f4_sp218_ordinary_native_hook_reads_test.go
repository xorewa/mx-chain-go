package hooks_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks/counters"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The fixture uses the native account trie and inert local application data.
// All hook operations below are read-only, with ordinary usage accounting.
func TestQualF4SP218OrdinaryNativeHookAccountReadback(t *testing.T) {
	mem := testscommon.NewMemDbMock()
	codec, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	storage := &storageManager.StorageManagerStub{GetCalled: mem.Get, PutCalled: mem.Put, GetFromCurrentEpochCalled: mem.Get, GetIdentifierCalled: mem.GetIdentifier, GetStateStatsHandlerCalled: mem.GetStateStatsHandler}
	tr, err := trie.NewTrie(storage, codec, hash, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := factory.NewAccountCreator(factory.ArgsAccountCreator{Hasher: hash, Marshaller: codec, EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: tr, Hasher: hash, Marshaller: codec, AccountFactory: creator, StateAccessesCollector: collector,
		StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(), SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(),
		AddressConverter: testscommon.NewPubkeyConverterMock(32),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	addr := make([]byte, 32)
	addr[8], addr[10] = 5, 7
	require.True(t, core.IsSmartContractAddress(addr))
	owner := bytes.Repeat([]byte{0x23}, 32)
	account, err := db.LoadAccount(addr)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	user.SetOwnerAddress(owner)
	user.SetCode([]byte("inert ordinary hook code metadata"))
	require.NoError(t, user.AddToBalance(big.NewInt(75)))
	user.IncreaseNonce(4)
	keys, values := [][]byte{[]byte("ordinary-name"), []byte("ordinary-setting")}, [][]byte{[]byte("sample"), []byte("enabled")}
	for i, key := range keys {
		require.NoError(t, user.SaveKeyValue(key, values[i]))
	}
	require.NoError(t, db.SaveAccount(user))
	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))

	args := createMockBlockChainHookArgs()
	args.Accounts, args.Marshalizer = db, codec
	last := &block.Header{Nonce: 10, Round: 20, TimeStamp: 30, RootHash: root, RandSeed: []byte("ordinary-last")}
	args.BlockChain = &testscommon.ChainHandlerStub{
		GetLastExecutedBlockInfoCalled: func() (uint64, []byte, []byte) {
			return last.Nonce, hash.Compute("ordinary last block"), root
		},
		GetLastExecutedBlockHeaderCalled: func() data.HeaderHandler { return last },
		GetGenesisHeaderCalled:           func() data.HeaderHandler { return &block.Header{} },
	}
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.MaxBlockchainHookCountersFlag)
	parser, err := parsers.NewESDTTransferParser(codec)
	require.NoError(t, err)
	counter, err := counters.NewUsageCounter(parser, args.EnableEpochsHandler)
	require.NoError(t, err)
	args.Counter = counter
	args.GasSchedule = testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{common.MaxPerTransaction: {
		"MaxBuiltInCallsPerTx": 10, "MaxNumberOfTransfersPerTx": 10, "MaxNumberOfTrieReadsPerTx": 10,
	}})
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hook.Close()) })

	require.Equal(t, root, hook.GetStateRootHash())
	require.Equal(t, uint64(10), hook.LastNonce())
	require.Equal(t, uint64(20), hook.LastRound())
	require.Equal(t, uint64(30), hook.LastTimeStamp())
	require.Equal(t, []byte("ordinary-last"), hook.LastRandomSeed())
	require.Zero(t, hook.LastEpoch())
	current := &block.Header{Nonce: 11, Round: 21, TimeStamp: 31, RandSeed: []byte("ordinary-current")}
	require.NoError(t, hook.SetCurrentHeader(current))
	require.Equal(t, uint64(11), hook.CurrentNonce())
	require.Equal(t, uint64(21), hook.CurrentRound())
	require.Equal(t, uint64(31), hook.CurrentTimeStamp())
	require.Equal(t, []byte("ordinary-current"), hook.CurrentRandomSeed())
	require.Zero(t, hook.CurrentEpoch())
	require.Equal(t, root, hook.GetStateRootHash())

	loaded, err := hook.GetUserAccount(addr)
	require.NoError(t, err)
	require.Equal(t, addr, loaded.AddressBytes())
	require.Equal(t, owner, loaded.GetOwnerAddress())
	require.Equal(t, uint64(4), loaded.GetNonce())
	require.Equal(t, big.NewInt(75), loaded.GetBalance())
	require.Equal(t, []byte("inert ordinary hook code metadata"), hook.GetCode(loaded))
	require.Equal(t, hash.Compute("inert ordinary hook code metadata"), loaded.GetCodeHash())
	for i, key := range keys {
		value, depth, err := hook.GetStorageData(addr, key)
		require.NoError(t, err)
		require.Equal(t, values[i], value)
		directValue, directDepth, err := loaded.AccountDataHandler().RetrieveValue(key)
		require.NoError(t, err)
		require.Equal(t, directValue, value)
		require.Equal(t, directDepth, depth)
	}
	want := map[string]uint64{"CrtBuiltInCallsPerTx": 0, "CrtNumberOfTransfersPerTx": 0, "CrtNumberOfTrieReadsPerTx": 2}
	snapshot := hook.GetCounterValues()
	require.Equal(t, want, snapshot)
	hook.ResetCounters()
	require.Equal(t, map[string]uint64{"CrtBuiltInCallsPerTx": 0, "CrtNumberOfTransfersPerTx": 0, "CrtNumberOfTrieReadsPerTx": 0}, hook.GetCounterValues())
	require.Equal(t, want, snapshot)
	finalRoot, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, finalRoot)
	require.Zero(t, db.JournalLen())
}

// Read two ordinary opaque cache records from the native in-memory provider.
// Fixture bytes are never interpreted or executed.
func TestQualF4SP218OrdinaryNativeHookCacheReadback(t *testing.T) {
	cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1})
	require.NoError(t, err)
	args := createMockBlockChainHookArgs()
	args.CompiledSCPool = cache
	args.GasSchedule = testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{common.MaxPerTransaction: {
		"MaxBuiltInCallsPerTx": 10, "MaxNumberOfTransfersPerTx": 10, "MaxNumberOfTrieReadsPerTx": 10,
	}})
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hook.Close()) })
	hash := blake2b.NewBlake2b()
	for _, label := range []string{"ordinary-a", "ordinary-b"} {
		key, value := hash.Compute(label), []byte(label)
		cache.Put(key, value, len(value))
		found, got := hook.GetCompiledCode(key)
		require.True(t, found)
		require.Equal(t, value, got)
	}
	require.Equal(t, 2, cache.Len())
}
