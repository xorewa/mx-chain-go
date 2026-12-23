package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	outportStub "github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/stretchr/testify/require"
)

// Production pruning timing (§3.4, revision 4). Each final block runs
// updateStateStorage (process/block/baseProcess.go:2676-2692): cancel the
// previous root's new-node set, then prune the previous root's old nodes with
// getPruningHandler (:3113-3121). For pruningDelay = 10 final blocks after a
// (re)start (shardblock.go:40) the handler disables removal, so those old
// nodes are evicted without being deleted
// (state/storagePruningManager/storagePruningManager.go:192-199). These
// helpers mirror that rule; they do not switch removal on directly.
const sp259PruningDelay = 10

func sp259PruningHandler(finalNonce, lastRestartNonce uint64) state.PruningHandler {
	if finalNonce < lastRestartNonce || finalNonce-lastRestartNonce <= sp259PruningDelay {
		return state.NewPruningHandler(state.DisableDataRemoval)
	}
	return state.NewPruningHandler(state.EnableDataRemoval)
}

func sp259FinalizeBlock(db *state.AccountsDB, prevRoot, currRoot []byte, finalNonce uint64) {
	if bytes.Equal(prevRoot, currRoot) {
		return
	}
	db.CancelPrune(prevRoot, state.NewRoot)
	db.PruneTrie(prevRoot, state.OldRoot, sp259PruningHandler(finalNonce, 0))
}

// sp259CommitBlocks commits blocks 1..count. Every block changes account 7;
// the block named touchGenesis also changes account 8, untouched since
// genesis, so its genesis leaf becomes an old node of that block.
func sp259CommitBlocks(t *testing.T, db *state.AccountsDB, genesisRoot []byte, count, touchGenesis uint64) []byte {
	t.Helper()
	prev := genesisRoot
	for nonce := uint64(1); nonce <= count; nonce++ {
		addresses := [][]byte{bytes.Repeat([]byte{7}, 32)}
		if nonce == touchGenesis {
			addresses = append(addresses, bytes.Repeat([]byte{8}, 32))
		}
		for _, address := range addresses {
			account, err := db.LoadAccount(address)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1)))
			require.NoError(t, db.SaveAccount(account))
		}
		root, err := db.Commit()
		require.NoError(t, err)
		sp259FinalizeBlock(db, prev, root, nonce)
		prev = root
	}
	return prev
}

func sp259GenesisAccountsMessage(t *testing.T, accountsDB *state.AccountsDB) *outport.Accounts {
	t.Helper()
	pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accountsDB)
	pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return accountsDB }}
	coreMock := pcf.coreData.(*factoryMock.CoreComponentsMock)
	coreMock.AddrPubKeyConv = testscommon.NewPubkeyConverterMock(32)
	if coreMock.NodesConfig == nil {
		coreMock.NodesConfig = &genesisMocks.NodesSetupStub{}
	}
	recorder := &sp259AccountsRecorder{OutportStub: &outportStub.OutportStub{HasDriversCalled: func() bool { return true }}}
	pcf.statusComponents = &mainFactoryMocks.StatusComponentsStub{Outport: recorder}
	_, err := pcf.indexAndReturnGenesisAccounts()
	require.NoError(t, err)
	require.Len(t, recorder.accounts, 1)
	return recorder.accounts[0]
}

func TestQualSP259GenesisEpochProductionPruningTiming(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}

	t.Run("inside the pruning delay the genesis state stays complete", func(t *testing.T) {
		retained := testscommon.CreateMemUnit()
		original := sp259RetainedAccounts(t, retained, true)
		genesisRoot := sp259OriginalGenesis(t, original)
		atOriginal := sp259GenesisAccountsMessage(t, original)
		// Block 10 changes a genesis-only leaf, still inside the delay.
		sp259CommitBlocks(t, original, genesisRoot, sp259PruningDelay, sp259PruningDelay)

		restart := sp259RetainedAccounts(t, retained, true)
		restored, err := prepareDRWAGenesisEpochUserState(restart, genesisRoot, true, m)
		require.NoError(t, err)
		require.True(t, restored)
		require.Equal(t, atOriginal, sp259GenesisAccountsMessage(t, restart), "same genesis accounts as the original start")
	})

	t.Run("after the delay pruning removes genesis-only nodes", func(t *testing.T) {
		retained := testscommon.CreateMemUnit()
		original := sp259RetainedAccounts(t, retained, true)
		genesisRoot := sp259OriginalGenesis(t, original)
		// Block 12 changes account 8's genesis leaf and is finalized after
		// the delay, so that old node is deleted.
		headRoot := sp259CommitBlocks(t, original, genesisRoot, 12, 12)
		require.ErrorIs(t, verifyDRWAStateComplete(sp259RetainedAccounts(t, retained, true), genesisRoot, m), errDRWAGenesisEpochState,
			"production timing removed a genesis node")

		t.Run("committed blocks: continue on storage bootstrap", func(t *testing.T) {
			restart := sp259RetainedAccounts(t, retained, true)
			restored, err := prepareDRWAGenesisEpochUserState(restart, genesisRoot, true, m)
			require.NoError(t, err)
			require.False(t, restored)
			live, err := restart.RootHash()
			require.NoError(t, err)
			require.True(t, common.IsEmptyTrie(live), "nothing written; the adapter waits for storage bootstrap")

			// What SaveAccounts (:682 -> :1432) then sends: the shard and
			// timestamps with an empty account map.
			message := sp259GenesisAccountsMessage(t, restart)
			require.Empty(t, message.AlteredAccounts)
			require.Equal(t, uint32(1), message.ShardID)

			// Storage bootstrap reverts to the selected block; D5b accepts it.
			require.NoError(t, restart.RecreateTrie(rootHolder(headRoot)))
			require.NoError(t, verifyDRWAStateComplete(restart, headRoot, m))
			own := &block.Header{ShardID: 0, Epoch: 0, RootHash: genesisRoot, ChainID: []byte("synthetic")}
			ownRaw, err := m.Marshal(own)
			require.NoError(t, err)
			plan := &drwaGenesisEpochRestartPlan{headers: map[uint32]data.HeaderHandler{0: own}, selfHash: blake2b.NewBlake2b().Compute(string(ownRaw))}
			chain := &sp259Chain{genesis: own, genesisHash: plan.selfHash, current: &block.Header{Nonce: 12}, currentRoot: headRoot}
			require.NoError(t, plan.verifyGenesisEpochBootstrapState(0, chain, restart, nil, m))

			// Remaining difference from upstream: if bootstrap falls back to
			// genesis (corrupt boot data), the pruned genesis state refuses.
			require.ErrorIs(t, plan.verifyGenesisEpochBootstrapState(0, &sp259Chain{genesis: own, genesisHash: plan.selfHash}, restart, nil, m),
				errDRWAGenesisEpochState)
		})
		t.Run("no committed block: the genesis state is required", func(t *testing.T) {
			restart := sp259RetainedAccounts(t, retained, true)
			restored, err := prepareDRWAGenesisEpochUserState(restart, genesisRoot, false, m)
			require.ErrorIs(t, err, errDRWAGenesisEpochState)
			require.False(t, restored)
		})
	})

	t.Run("before the first block", func(t *testing.T) {
		retained := testscommon.CreateMemUnit()
		original := sp259RetainedAccounts(t, retained, true)
		genesisRoot := sp259OriginalGenesis(t, original)
		restart := sp259RetainedAccounts(t, retained, true)
		restored, err := prepareDRWAGenesisEpochUserState(restart, genesisRoot, false, m)
		require.NoError(t, err)
		require.True(t, restored)
	})

	t.Run("committed-block test mirrors storage bootstrap", func(t *testing.T) {
		require.False(t, drwaGenesisEpochHasCommittedBlock(0, 0))
		require.False(t, drwaGenesisEpochHasCommittedBlock(5, 5))
		require.True(t, drwaGenesisEpochHasCommittedBlock(6, 5))
		require.False(t, drwaGenesisEpochHasCommittedBlock(-1, 0))
	})

	t.Run("arguments", func(t *testing.T) {
		_, err := prepareDRWAGenesisEpochUserState(nil, []byte("root"), true, m)
		require.ErrorIs(t, err, errDRWAGenesisEpochState)
		_, err = prepareDRWAGenesisEpochUserState(&sp259RootAdapter{}, nil, true, m)
		require.ErrorIs(t, err, errDRWAGenesisEpochState)
		_, err = prepareDRWAGenesisEpochUserState(&sp259RootAdapter{}, []byte("root"), true, nil)
		require.ErrorIs(t, err, errDRWAGenesisEpochState)
		restored, err := prepareDRWAGenesisEpochUserState(&sp259FailingRecreate{sp259RootAdapter{root: []byte("x")}}, []byte("root"), true, m)
		require.ErrorIs(t, err, errDRWAGenesisEpochState, "an adapter that cannot even be reset refuses")
		require.False(t, restored)
	})
}

type sp259FailingRecreate struct{ sp259RootAdapter }

func (a *sp259FailingRecreate) RecreateTrie(common.RootHashHolder) error {
	return errSP259SyntheticRecreate
}

var errSP259SyntheticRecreate = errorString("synthetic recreate failure")

type errorString string

func (e errorString) Error() string { return string(e) }
