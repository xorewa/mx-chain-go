package processing

import (
	"bytes"
	"errors"
	"math/big"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	integrationMock "github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager/evictionWaitingList"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SP2-59 genesis-epoch restart, revision 3: tests for the validation
// findings F-2.1, F-2.2, C-1, V-3 and V-4. Every database, header and record
// here is synthetic. "Retained" means one in-memory storer shared by the
// original start and the restart, as a node's trie database is.

// sp259RetainedAccounts opens an AccountsDB over the retained trie storer,
// with real state pruning (eviction waiting list) when pruning is true.
func sp259RetainedAccounts(t *testing.T, retained storage.Storer, pruning bool) *state.AccountsDB {
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	args := storageMock.GetStorageManagerArgs()
	args.MainStorer, args.Marshalizer, args.Hasher = retained, m, h
	storageManager, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	tr, err := trie.NewTrie(storageManager, m, h, flags, 5)
	require.NoError(t, err)
	ewl, err := evictionWaitingList.NewMemoryEvictionWaitingList(evictionWaitingList.MemoryEvictionWaitingListArgs{RootHashesSize: 100, HashesSize: 10000})
	require.NoError(t, err)
	spm, err := storagePruningManager.NewStoragePruningManager(ewl, 1000)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{Hasher: h, Marshaller: m, EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: h, Marshaller: m, AccountFactory: creator,
		StoragePruningManager: spm, AddressConverter: &testscommon.PubkeyConverterMock{},
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), StateAccessesCollector: collector, PruningEnabled: pruning})
	require.NoError(t, err)
	return db
}

// sp259OriginalGenesis commits a genesis with the synthetic DRWA minimum in
// the system account's data trie and two funded accounts, as an original
// metachain start does, and returns its root.
func sp259OriginalGenesis(t *testing.T, db *state.AccountsDB) []byte {
	t.Helper()
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, db, records, retainedBytes, newRecordsPerEpoch)
	for _, address := range [][]byte{bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)} {
		account, err := db.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1000)))
		require.NoError(t, db.SaveAccount(account))
	}
	root, err := db.Commit()
	require.NoError(t, err)
	return root
}

// sp259FirstBlock commits one block that changes a genesis account and the
// system account's data trie. With pruning, the genesis-only nodes are then
// removed as a finalized block removes them.
func sp259FirstBlock(t *testing.T, db *state.AccountsDB, genesisRoot []byte, prune bool) []byte {
	t.Helper()
	account, err := db.LoadAccount(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1)))
	require.NoError(t, db.SaveAccount(account))
	system, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte(core.ProtectedKeyPrefix+"DRWA@sp259@block1"), []byte{1}))
	require.NoError(t, db.SaveAccount(system))
	root, err := db.Commit()
	require.NoError(t, err)
	if prune {
		// As on a node once each block is final: the genesis and the block
		// keep their new nodes, and the genesis-only nodes are evicted.
		db.CancelPrune(genesisRoot, state.NewRoot)
		db.CancelPrune(root, state.NewRoot)
		db.PruneTrie(genesisRoot, state.OldRoot, state.NewPruningHandler(state.EnableDataRemoval))
	}
	return root
}

func sp259StateRestoreRefused(db *state.AccountsDB, root []byte) error {
	return restoreDRWAGenesisEpochUserState(db, root, &marshal.GogoProtoMarshalizer{})
}

// F-2.1: before the first committed block, upstream storage bootstrap sets no
// state (validator: TestValSP259GenesisEpochBootstrapBeforeFirstBlockRestoresNoState).
// D5 restores the captured genesis root from the retained storer, read-only,
// with pruning off and on.
func TestQualSP259GenesisEpochStateBeforeFirstBlock(t *testing.T) {
	for _, pruning := range []bool{false, true} {
		retained := testscommon.CreateMemUnit()
		original := sp259RetainedAccounts(t, retained, pruning)
		genesisRoot := sp259OriginalGenesis(t, original)

		restart := sp259RetainedAccounts(t, retained, pruning)
		empty, err := restart.RootHash()
		require.NoError(t, err)
		require.True(t, common.IsEmptyTrie(empty), "red: the restart adapter starts empty and nothing else sets the genesis state")

		before := sp259StoredKeys(t, retained)
		require.NoError(t, sp259StateRestoreRefused(restart, genesisRoot), "pruning=%v", pruning)
		live, err := restart.RootHash()
		require.NoError(t, err)
		require.Equal(t, genesisRoot, live)
		system, err := restart.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		_, _, err = system.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@registry@count"))
		require.NoError(t, err, "the DRWA minimum genesis data trie is readable after the restore")
		require.Equal(t, before, sp259StoredKeys(t, retained), "the restore writes nothing")
		require.NoError(t, restart.Close())
		require.NoError(t, original.Close())
	}
}

// After the first block: with pruning off the genesis state stays complete
// and D5 restores it. With pruning on, the genesis-only nodes are gone and D5
// refuses instead of continuing on missing state (fail closed).
func TestQualSP259GenesisEpochStateAfterFirstBlock(t *testing.T) {
	for _, pruning := range []bool{false, true} {
		retained := testscommon.CreateMemUnit()
		original := sp259RetainedAccounts(t, retained, pruning)
		genesisRoot := sp259OriginalGenesis(t, original)
		blockRoot := sp259FirstBlock(t, original, genesisRoot, pruning)
		if pruning {
			require.Eventually(t, func() bool {
				return original.RecreateTrie(rootHolder(genesisRoot)) != nil ||
					verifyDRWAStateComplete(original, genesisRoot, &marshal.GogoProtoMarshalizer{}) != nil
			}, 5*time.Second, 10*time.Millisecond, "pruning removed genesis-only nodes")
		}

		restart := sp259RetainedAccounts(t, retained, pruning)
		err := sp259StateRestoreRefused(restart, genesisRoot)
		if pruning {
			require.ErrorIs(t, err, errDRWAGenesisEpochState)
		} else {
			require.NoError(t, err)
		}
		// The block state itself stays complete in both cases.
		require.NoError(t, restart.RecreateTrie(rootHolder(blockRoot)))
		require.NoError(t, verifyDRWAStateComplete(restart, blockRoot, &marshal.GogoProtoMarshalizer{}))
		require.NoError(t, restart.Close())
		require.NoError(t, original.Close())
	}
}

// A missing main-trie root and a missing data-trie node each refuse.
func TestQualSP259GenesisEpochStateMissingNodesRefuse(t *testing.T) {
	retained := testscommon.CreateMemUnit()
	original := sp259RetainedAccounts(t, retained, false)
	genesisRoot := sp259OriginalGenesis(t, original)
	system, err := original.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	dataRoot := system.(state.UserAccountHandler).GetRootHash()
	require.False(t, common.IsEmptyTrie(dataRoot))

	t.Run("data trie node missing", func(t *testing.T) {
		missing := testscommon.CreateMemUnit()
		copyAllBut(t, retained, missing, dataRoot)
		restart := sp259RetainedAccounts(t, missing, false)
		require.ErrorIs(t, sp259StateRestoreRefused(restart, genesisRoot), errDRWAGenesisEpochState)
	})
	t.Run("main trie root missing", func(t *testing.T) {
		missing := testscommon.CreateMemUnit()
		copyAllBut(t, retained, missing, genesisRoot)
		restart := sp259RetainedAccounts(t, missing, false)
		require.ErrorIs(t, sp259StateRestoreRefused(restart, genesisRoot), errDRWAGenesisEpochState)
	})
	t.Run("every single missing node", func(t *testing.T) {
		// Every node reachable from the genesis root: the main trie and the
		// system account's data trie. Unreachable leftovers of intermediate
		// commits are not genesis state and are not required.
		var nodes [][]byte
		for _, root := range [][]byte{genesisRoot, dataRoot} {
			tr, trieErr := original.GetTrie(root)
			require.NoError(t, trieErr)
			hashes, hashErr := tr.GetAllHashes()
			require.NoError(t, hashErr)
			nodes = append(nodes, hashes...)
		}
		require.Greater(t, len(nodes), 2)
		for _, node := range nodes {
			missing := testscommon.CreateMemUnit()
			copyAllBut(t, retained, missing, node)
			restart := sp259RetainedAccounts(t, missing, false)
			require.ErrorIs(t, sp259StateRestoreRefused(restart, genesisRoot), errDRWAGenesisEpochState, "node %x", node)
		}
	})
	t.Run("missing root seen by the completeness check alone", func(t *testing.T) {
		missing := testscommon.CreateMemUnit()
		copyAllBut(t, retained, missing, genesisRoot)
		restart := sp259RetainedAccounts(t, missing, false)
		require.ErrorIs(t, verifyDRWAStateComplete(restart, genesisRoot, &marshal.GogoProtoMarshalizer{}), errDRWAGenesisEpochState)
	})
	t.Run("recreated root differs", func(t *testing.T) {
		require.ErrorIs(t, restoreDRWAGenesisEpochUserState(&sp259RootAdapter{root: []byte("other")}, genesisRoot,
			&marshal.GogoProtoMarshalizer{}), errDRWAGenesisEpochState)
	})
	t.Run("arguments", func(t *testing.T) {
		require.ErrorIs(t, restoreDRWAGenesisEpochUserState(nil, genesisRoot, &marshal.GogoProtoMarshalizer{}), errDRWAGenesisEpochState)
		require.ErrorIs(t, restoreDRWAGenesisEpochUserState(original, nil, &marshal.GogoProtoMarshalizer{}), errDRWAGenesisEpochState)
		require.ErrorIs(t, restoreDRWAGenesisEpochUserState(original, genesisRoot, nil), errDRWAGenesisEpochState)
	})
}

func rootHolder(root []byte) common.RootHashHolder {
	return holders.NewDefaultRootHashesHolder(root)
}

func sp259StoredKeys(t *testing.T, s storage.Storer) int {
	t.Helper()
	count := 0
	s.RangeKeys(func([]byte, []byte) bool {
		count++
		return true
	})
	return count
}

func copyAllBut(t *testing.T, from, to storage.Storer, skip []byte) {
	t.Helper()
	from.RangeKeys(func(key, value []byte) bool {
		if !bytes.Equal(key, skip) {
			require.NoError(t, to.Put(bytes.Clone(key), bytes.Clone(value)))
		}
		return true
	})
}

// C-1: the recomputed validator statistics root must equal the captured one.
func TestQualSP259GenesisEpochValidatorStatsCompareAndRefuse(t *testing.T) {
	captured := []byte("captured validator statistics root")
	plan := &drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{
		core.MetachainShardId: &block.MetaBlock{ValidatorStatsRootHash: captured},
	}}
	require.NoError(t, plan.checkValidatorStatsRoot(bytes.Clone(captured)))
	require.ErrorIs(t, plan.checkValidatorStatsRoot([]byte("recomputed from changed nodes setup")), errDRWAGenesisEpochState)
	require.ErrorIs(t, plan.checkValidatorStatsRoot(nil), errDRWAGenesisEpochState)
	require.ErrorIs(t, (&drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{}}).checkValidatorStatsRoot(captured), errDRWAGenesisEpochState)
	var none *drwaGenesisEpochRestartPlan
	require.ErrorIs(t, none.checkValidatorStatsRoot(captured), errDRWAGenesisEpochState)
}

type sp259Chain struct {
	genesis     data.HeaderHandler
	genesisHash []byte
	current     data.HeaderHandler
	currentRoot []byte
	executed    []byte
}

func (c *sp259Chain) GetGenesisHeader() data.HeaderHandler      { return c.genesis }
func (c *sp259Chain) GetGenesisHeaderHash() []byte              { return c.genesisHash }
func (c *sp259Chain) GetCurrentBlockHeader() data.HeaderHandler { return c.current }
func (c *sp259Chain) GetCurrentBlockRootHash() []byte           { return c.currentRoot }
func (c *sp259Chain) GetLastExecutedBlockInfo() (uint64, []byte, []byte) {
	return 0, nil, c.executed
}

type sp259RootAdapter struct {
	state.AccountsAdapter
	root []byte
}

func (a *sp259RootAdapter) RootHash() ([]byte, error)                { return a.root, nil }
func (a *sp259RootAdapter) RecreateTrie(common.RootHashHolder) error { return nil }
func (a *sp259RootAdapter) IsInterfaceNil() bool                     { return a == nil }

// F-2.2: upstream drops a failed revert to the genesis roots (validator:
// TestValSP259GenesisEpochBootstrapRestoreToGenesisHidesRevertFailure). The
// post-bootstrap check refuses whenever the live roots are not the roots of
// the block bootstrap selected, or the genesis state is incomplete.
func TestQualSP259GenesisEpochPostBootstrapCheck(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	retained := testscommon.CreateMemUnit()
	original := sp259RetainedAccounts(t, retained, false)
	genesisRoot := sp259OriginalGenesis(t, original)
	own := &block.Header{ShardID: 0, Epoch: 0, RootHash: genesisRoot, ChainID: []byte("synthetic")}
	peerRoot := []byte("captured peer root")
	meta := &block.MetaBlock{Epoch: 0, RootHash: []byte("meta root"), ValidatorStatsRootHash: peerRoot, ChainID: []byte("synthetic")}
	ownRaw, err := m.Marshal(own)
	require.NoError(t, err)
	plan := &drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{0: own, core.MetachainShardId: meta},
		selfHash: h.Compute(string(ownRaw))}
	atGenesis := func() *sp259Chain { return &sp259Chain{genesis: own, genesisHash: plan.selfHash} }

	t.Run("fallback to genesis after a dropped failed revert", func(t *testing.T) {
		restart := sp259RetainedAccounts(t, retained, false)
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, atGenesis(), restart, nil, m), errDRWAGenesisEpochState,
			"live root still empty: the revert to the genesis roots did not happen")
		require.NoError(t, sp259StateRestoreRefused(restart, genesisRoot))
		require.NoError(t, plan.verifyGenesisEpochBootstrapState(0, atGenesis(), restart, nil, m))
	})
	t.Run("genesis state incomplete", func(t *testing.T) {
		system, getErr := original.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, getErr)
		missing := testscommon.CreateMemUnit()
		copyAllBut(t, retained, missing, system.(state.UserAccountHandler).GetRootHash())
		restart := sp259RetainedAccounts(t, missing, false)
		require.NoError(t, restart.RecreateTrie(rootHolder(genesisRoot)))
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, atGenesis(), restart, nil, m), errDRWAGenesisEpochState)
	})
	t.Run("bootstrap selected a block", func(t *testing.T) {
		chain := atGenesis()
		chain.current, chain.currentRoot = &block.Header{Nonce: 3}, []byte("block root")
		require.NoError(t, plan.verifyGenesisEpochBootstrapState(0, chain, &sp259RootAdapter{root: []byte("block root")}, nil, m))
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, chain, &sp259RootAdapter{root: genesisRoot}, nil, m), errDRWAGenesisEpochState)
		// On an earlier-than-V3 header the root bootstrap recorded with the
		// block governs (possibly the scheduled root); V3 is covered in
		// val_sp259_r3_metachain_v3_peer_root_test.go.
		chain.executed = []byte("executed root")
		require.NoError(t, plan.verifyGenesisEpochBootstrapState(0, chain, &sp259RootAdapter{root: []byte("block root")}, nil, m))
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, chain, &sp259RootAdapter{root: []byte("executed root")}, nil, m), errDRWAGenesisEpochState)
	})
	t.Run("chain genesis is not the captured header", func(t *testing.T) {
		restart := sp259RetainedAccounts(t, retained, false)
		require.NoError(t, sp259StateRestoreRefused(restart, genesisRoot))
		chain := atGenesis()
		chain.genesisHash = []byte("other hash")
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, chain, restart, nil, m), errDRWAGenesisEpochState)
		chain = atGenesis()
		chain.genesis = &block.Header{ShardID: 0, RootHash: genesisRoot}
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, chain, restart, nil, m), errDRWAGenesisEpochState)
	})
	t.Run("metachain peer root", func(t *testing.T) {
		metaRaw, marshalErr := m.Marshal(meta)
		require.NoError(t, marshalErr)
		metaPlan := &drwaGenesisEpochRestartPlan{headers: plan.headers, selfHash: h.Compute(string(metaRaw))}
		chain := &sp259Chain{genesis: meta, genesisHash: metaPlan.selfHash, current: &block.MetaBlock{Nonce: 2, ValidatorStatsRootHash: []byte("peer at block")},
			currentRoot: []byte("meta block root")}
		user := &sp259RootAdapter{root: []byte("meta block root")}
		require.NoError(t, metaPlan.verifyGenesisEpochBootstrapState(core.MetachainShardId, chain, user, &sp259RootAdapter{root: []byte("peer at block")}, m))
		require.ErrorIs(t, metaPlan.verifyGenesisEpochBootstrapState(core.MetachainShardId, chain, user, &sp259RootAdapter{root: peerRoot}, m), errDRWAGenesisEpochState)
		require.ErrorIs(t, metaPlan.verifyGenesisEpochBootstrapState(core.MetachainShardId, chain, user, nil, m), errDRWAGenesisEpochState)
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, atGenesis(), user, &sp259RootAdapter{root: peerRoot}, m), errDRWAGenesisEpochState,
			"an execution shard takes no peer adapter")
	})
	t.Run("metachain at genesis", func(t *testing.T) {
		metaGenesis := &block.MetaBlock{Epoch: 0, RootHash: genesisRoot, ValidatorStatsRootHash: peerRoot, ChainID: []byte("synthetic")}
		metaRaw, marshalErr := m.Marshal(metaGenesis)
		require.NoError(t, marshalErr)
		metaPlan := &drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{core.MetachainShardId: metaGenesis},
			selfHash: h.Compute(string(metaRaw))}
		chain := &sp259Chain{genesis: metaGenesis, genesisHash: metaPlan.selfHash}
		restart := sp259RetainedAccounts(t, retained, false)
		require.NoError(t, sp259StateRestoreRefused(restart, genesisRoot))
		require.NoError(t, metaPlan.verifyGenesisEpochBootstrapState(core.MetachainShardId, chain, restart, &sp259RootAdapter{root: peerRoot}, m))
		require.ErrorIs(t, metaPlan.verifyGenesisEpochBootstrapState(core.MetachainShardId, chain, restart,
			&sp259RootAdapter{root: []byte("recomputed peer root")}, m), errDRWAGenesisEpochState)
	})
	t.Run("arguments", func(t *testing.T) {
		var none *drwaGenesisEpochRestartPlan
		require.ErrorIs(t, none.verifyGenesisEpochBootstrapState(0, atGenesis(), original, nil, m), errDRWAGenesisEpochState)
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(1, atGenesis(), original, nil, m), errDRWAGenesisEpochState)
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, nil, original, nil, m), errDRWAGenesisEpochState)
		require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, atGenesis(), original, nil, nil), errDRWAGenesisEpochState)
	})
	require.NoError(t, original.Close())
}

// V-3 option (c): what indexGenesisBlocks writes at the original start is
// read back, not written again. The original writes are made here by the
// upstream writers themselves.
func TestQualSP259GenesisEpochIndexingReadBack(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	conv := uint64ByteSlice.NewBigEndianConverter()
	for _, self := range []uint32{0, core.MetachainShardId} {
		store := genericMocks.NewChainStorerMock(0)
		pcf := &processComponentsFactory{
			bootstrapComponents: &mainFactoryMocks.BootstrapComponentsStub{ShCoordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: self, NoShards: 2}},
			data:                &integrationMock.DataComponentsStub{Store: store},
			coreData:            &factoryMock.CoreComponentsMock{IntMarsh: m, Hash: h, UInt64ByteSliceConv: conv},
		}
		var own data.HeaderHandler = &block.Header{ShardID: self, RootHash: []byte("genesis root"), ChainID: []byte("synthetic")}
		if self == core.MetachainShardId {
			own = &block.MetaBlock{RootHash: []byte("genesis root"), ValidatorStatsRootHash: []byte("peer"), ChainID: []byte("synthetic")}
		}
		ownRaw, err := m.Marshal(own)
		require.NoError(t, err)
		ownHash := h.Compute(string(ownRaw))
		txs := []*transaction.Transaction{{Nonce: 1, Value: big.NewInt(5), SndAddr: []byte("minter"), RcvAddr: []byte("a")},
			{Nonce: 2, Value: big.NewInt(6), SndAddr: []byte("minter"), RcvAddr: []byte("b")}}
		stored := map[string]data.TransactionHandler{}
		var hashes [][]byte
		for _, tx := range txs {
			raw, marshalErr := m.Marshal(tx)
			require.NoError(t, marshalErr)
			hash := h.Compute(string(raw))
			hashes = append(hashes, hash)
			stored[string(hash)] = tx
		}
		miniBlocks := []*block.MiniBlock{{TxHashes: hashes, SenderShardID: self, ReceiverShardID: self, Type: block.TxBlock}}
		body := getGenesisBlockForShard(miniBlocks, self)

		// The original start's writes: :1672, :1678, :1686, :1691.
		require.NoError(t, pcf.saveGenesisMiniBlocksToStorage(miniBlocks))
		require.NoError(t, pcf.saveGenesisTxsToStorage(stored))
		require.NoError(t, store.Put(dataRetriever.GetHdrNonceHashDataUnit(self), conv.ToByteSlice(own.GetNonce()), ownHash))
		altered := own.ShallowClone()
		require.NoError(t, altered.SetTxCount(uint32(len(txs))))
		require.NoError(t, pcf.saveAlteredGenesisHeaderToStorage(altered, bytes.Clone(ownHash), body, getGenesisIntraShardMiniblocks(miniBlocks), nil))

		plan := &drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{self: own}, selfHash: ownHash}
		counting := &sp259CountingStore{inner: store}
		indexing, err := plan.readGenesisIndexing(self, counting, conv, m, h)
		require.NoError(t, err)
		require.Zero(t, counting.puts, "read back only")
		require.Equal(t, body, indexing.body)
		require.Equal(t, stored, indexing.transactions)
		alteredRaw, err := m.Marshal(indexing.altered)
		require.NoError(t, err)
		expectedAltered, err := m.Marshal(altered)
		require.NoError(t, err)
		require.Equal(t, expectedAltered, alteredRaw)

		// Refusals: a tampered transaction, a missing miniblock, an altered
		// header that is not the captured one, a wrong "_genesis" nonce slot.
		for name, tamper := range map[string]func(*sp259CountingStore){
			"transaction bytes":   func(s *sp259CountingStore) { s.override(dataRetriever.TransactionUnit, hashes[0], []byte("x")) },
			"transaction missing": func(s *sp259CountingStore) { s.override(dataRetriever.TransactionUnit, hashes[0], nil) },
			"another valid transaction under the hash": func(s *sp259CountingStore) {
				other, marshalErr := m.Marshal(&transaction.Transaction{Nonce: 9, Value: big.NewInt(5), SndAddr: []byte("minter"), RcvAddr: []byte("a")})
				require.NoError(t, marshalErr)
				s.override(dataRetriever.TransactionUnit, hashes[0], other)
			},
			"another valid miniblock under the hash": func(s *sp259CountingStore) {
				// Same shards, type and count, transactions in another order.
				other, marshalErr := m.Marshal(&block.MiniBlock{TxHashes: [][]byte{hashes[1], hashes[0]}, SenderShardID: self,
					ReceiverShardID: self, Type: block.TxBlock})
				require.NoError(t, marshalErr)
				s.override(dataRetriever.MiniBlockUnit, indexing.altered.GetMiniBlockHeaderHandlers()[0].GetHash(), other)
			},
			"miniblock missing": func(s *sp259CountingStore) {
				s.override(dataRetriever.MiniBlockUnit, indexing.altered.GetMiniBlockHeaderHandlers()[0].GetHash(), nil)
			},
			"altered header root": func(s *sp259CountingStore) {
				other := indexing.altered.ShallowClone()
				require.NoError(t, other.SetRootHash([]byte("genesis ROOT")))
				raw, marshalErr := m.Marshal(other)
				require.NoError(t, marshalErr)
				s.override(dataRetriever.GetHeadersDataUnit(self), append(bytes.Clone(ownHash), []byte(common.GenesisStorageSuffix)...), raw)
			},
			"altered header missing": func(s *sp259CountingStore) {
				s.override(dataRetriever.GetHeadersDataUnit(self), append(bytes.Clone(ownHash), []byte(common.GenesisStorageSuffix)...), nil)
			},
			"altered header undecodable": func(s *sp259CountingStore) {
				s.override(dataRetriever.GetHeadersDataUnit(self), append(bytes.Clone(ownHash), []byte(common.GenesisStorageSuffix)...), []byte{0xff, 0xff})
			},
			"miniblock header disagrees with the miniblock": func(s *sp259CountingStore) {
				other := indexing.altered.ShallowClone()
				handlers := other.GetMiniBlockHeaderHandlers()
				changed := *handlers[0].(*block.MiniBlockHeader)
				changed.TxCount++
				require.NoError(t, other.SetMiniBlockHeaderHandlers([]data.MiniBlockHeaderHandler{&changed}))
				raw, marshalErr := m.Marshal(other)
				require.NoError(t, marshalErr)
				s.override(dataRetriever.GetHeadersDataUnit(self), append(bytes.Clone(ownHash), []byte(common.GenesisStorageSuffix)...), raw)
			},
			"genesis nonce slot": func(s *sp259CountingStore) {
				s.override(dataRetriever.GetHdrNonceHashDataUnit(self),
					append(conv.ToByteSlice(own.GetNonce()), []byte(common.GenesisStorageSuffix)...), ownHash)
			},
		} {
			tampered := &sp259CountingStore{inner: store}
			tamper(tampered)
			result, readErr := plan.readGenesisIndexing(self, tampered, conv, m, h)
			require.ErrorIs(t, readErr, errDRWAGenesisEpochState, name)
			require.Nil(t, result, name)
			if strings.Contains(name, "missing") || name == "genesis nonce slot" {
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr), name)
			}
		}
		var none *drwaGenesisEpochRestartPlan
		_, err = none.readGenesisIndexing(self, store, conv, m, h)
		require.ErrorIs(t, err, errDRWAGenesisEpochState)
		_, err = plan.readGenesisIndexing(1, store, conv, m, h)
		require.ErrorIs(t, err, errDRWAGenesisEpochState)
	}
}

type sp259CountingStore struct {
	inner     drwaGenesisHeaderStore
	overrides map[string][]byte
	puts      int
}

func (s *sp259CountingStore) override(unit dataRetriever.UnitType, key, value []byte) {
	if s.overrides == nil {
		s.overrides = map[string][]byte{}
	}
	s.overrides[string(rune(unit))+string(key)] = value
}

func (s *sp259CountingStore) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if value, ok := s.overrides[string(rune(unit))+string(key)]; ok {
		if value == nil {
			return nil, errors.New("synthetic missing key")
		}
		return value, nil
	}
	return s.inner.Get(unit, key)
}

func (s *sp259CountingStore) Put(dataRetriever.UnitType, []byte, []byte) error {
	s.puts++
	return nil
}

// The new functions stay inactive: no production code outside their file
// may call them until the activation change (D9).
func TestQualSP259GenesisEpochStateHasNoProductionCaller(t *testing.T) {
	cmd := exec.Command("git", "grep", "-n", "-E",
		`restoreDRWAGenesisEpochUserState\(|verifyDRWAStateComplete\(|readDRWATrieLeaves\(|checkValidatorStatsRoot\(|`+
			`verifyGenesisEpochBootstrapState\(|readGenesisIndexing\(|newGenesisEpochPersistedNativeAcceptedHistory\(|`+
			`drwaBootstrapSelectedRoots\(|drwaGenesisEpochHasCommittedBlock\(|prepareDRWAGenesisEpochUserState\(`,
		"--", "*.go", ":!*_test.go")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	require.NoError(t, err, "the census must find the committed declarations")
	declarations := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		file, _, _ := strings.Cut(line, ":")
		require.Equal(t, "factory/processing/drwaGenesisEpochRestartState.go", file, line)
		if strings.Contains(line, ":func ") {
			declarations++
		}
	}
	require.Equal(t, 10, declarations)
}
