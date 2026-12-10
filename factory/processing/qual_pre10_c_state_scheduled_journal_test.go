package processing_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

func TestQualPre10CStateInstalledScheduledJournal(t *testing.T) {
	coord := mock.NewMultiShardsCoordinatorMock(2)
	args := components.GetProcessComponentsFactoryArgs(coord)
	order := ordering.NewOrderedCollection()
	args.TxExecutionOrderHandler = order
	args.Config.LogsAndEvents.SaveInStorageEnabled = true
	t.Cleanup(func() {
		for _, v := range []interface{}{args.BootstrapComponents, args.StatusComponents, args.StatusCoreComponents, args.State, args.Data, args.Network, args.Crypto, args.CoreData} {
			if closer, ok := v.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		}
	})
	factory, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	managed, err := processComp.NewManagedProcessComponents(factory)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	owner, bp := managed.ScheduledTxsExecutionHandler(), managed.BlockProcessor()
	logger, ok := managed.TxLogsProcessor().(process.TransactionLogProcessor)
	require.True(t, ok)
	queue, ok := owner.(interface {
		GetScheduledTxs() []data.TransactionHandler
	})
	require.True(t, ok)
	user, peer := args.State.AccountsAdapter(), args.State.PeerAccounts()
	codec, hasher := args.CoreData.InternalMarshalizer(), args.CoreData.Hasher()

	sender, receiver := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x44}, 32)
	initial := new(big.Int).Exp(big.NewInt(10), big.NewInt(23), nil)
	a, err := user.LoadAccount(sender)
	require.NoError(t, err)
	require.NoError(t, a.(state.UserAccountHandler).AddToBalance(initial))
	require.NoError(t, user.SaveAccount(a))
	before, err := user.Commit()
	require.NoError(t, err)
	before = bytes.Clone(before)
	peerBefore, err := peer.RootHash()
	require.NoError(t, err)
	peerBefore = bytes.Clone(peerBefore)
	require.Zero(t, user.JournalLen())
	require.Zero(t, peer.JournalLen())
	haveTime := func() time.Duration { return time.Second }

	storer, err := args.Data.StorageService().GetStorer(dataRetriever.ScheduledSCRsUnit)
	require.NoError(t, err)
	emptyKey := hasher.Compute("ordinary empty scheduled block")
	// Factory genesis may already record ordinary execution order and logs.
	// Preserve its observed prefix instead of silently clearing it.
	orderBefore := order.GetItems()
	for i := range orderBefore {
		orderBefore[i] = bytes.Clone(orderBefore[i])
	}
	logsBefore, err := json.Marshal(logger.GetAllCurrentLogs())
	require.NoError(t, err)
	proposal := args.State.AccountsAdapterProposal()
	proposalBefore, err := proposal.RootHash()
	require.NoError(t, err)
	proposalBefore = bytes.Clone(proposalBefore)
	proposalJournal := proposal.JournalLen()
	require.NoError(t, bp.ProcessScheduledBlock(&block.HeaderV2{Header: &block.Header{ShardID: coord.SelfId()}}, &block.Body{}, haveTime))
	require.Equal(t, before, owner.GetScheduledRootHash())
	require.Equal(t, process.GetZeroGasAndFees(), owner.GetScheduledGasAndFees())
	owner.SaveStateIfNeeded(emptyKey)
	_, emptyErr := storer.Get(emptyKey)
	require.Error(t, emptyErr)
	absent, err := owner.GetScheduledRootHashForHeader(emptyKey)
	require.EqualError(t, err, emptyErr.Error())
	require.IsType(t, emptyErr, err)
	require.Nil(t, absent)
	require.Equal(t, before, owner.GetScheduledRootHash())
	require.Empty(t, queue.GetScheduledTxs())
	require.Empty(t, owner.GetScheduledIntermediateTxs())
	require.Empty(t, owner.GetScheduledMiniBlocks())
	require.Equal(t, orderBefore, order.GetItems())
	logsNow, err := json.Marshal(logger.GetAllCurrentLogs())
	require.NoError(t, err)
	require.Equal(t, logsBefore, logsNow)
	ur, err := user.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, ur)
	pr, err := peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, peerBefore, pr)
	prop, err := proposal.RootHash()
	require.NoError(t, err)
	require.Equal(t, proposalBefore, prop)
	require.Equal(t, proposalJournal, proposal.JournalLen())
	require.Zero(t, user.JournalLen())
	require.Zero(t, peer.JournalLen())

	// Ordinary local transfer, not an authenticated block or a network operation.
	tx := &transaction.Transaction{Nonce: 0, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver, GasPrice: 1_000_000_000, GasLimit: 50_000, Version: 1}
	hash, err := core.CalculateHash(codec, hasher, tx)
	require.NoError(t, err)
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: coord.SelfId(), ReceiverShardID: coord.SelfId(), TxHashes: [][]byte{hash}}
	mbHash, err := core.CalculateHash(codec, hasher, mb)
	require.NoError(t, err)
	mbh := block.MiniBlockHeader{Hash: mbHash, Type: block.TxBlock, SenderShardID: coord.SelfId(), ReceiverShardID: coord.SelfId(), TxCount: 1}
	require.NoError(t, mbh.SetProcessingType(int32(block.Scheduled)))
	h := &block.HeaderV2{Header: &block.Header{ShardID: coord.SelfId(), MiniBlockHeaders: []block.MiniBlockHeader{mbh}}}
	require.True(t, owner.AddScheduledTx(hash, tx))
	require.NoError(t, bp.ProcessScheduledBlock(h, &block.Body{MiniBlocks: []*block.MiniBlock{mb}}, haveTime))
	after, err := user.RootHash()
	require.NoError(t, err)
	after = bytes.Clone(after)
	require.NotEqual(t, before, after)
	require.Equal(t, after, owner.GetScheduledRootHash())
	received, err := user.GetExistingAccount(receiver)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(7), received.(state.UserAccountHandler).GetBalance())
	sent, err := user.GetExistingAccount(sender)
	require.NoError(t, err)
	require.EqualValues(t, 1, sent.GetNonce())
	fee := owner.GetScheduledGasAndFees()
	require.Equal(t, new(big.Int).Mul(new(big.Int).SetUint64(tx.GasLimit), new(big.Int).SetUint64(tx.GasPrice)), fee.AccumulatedFees)
	require.Zero(t, fee.DeveloperFees.Sign())
	expectedTotal := new(big.Int).Sub(initial, big.NewInt(7))
	expectedTotal.Sub(expectedTotal, fee.AccumulatedFees)
	require.Equal(t, expectedTotal, sent.(state.UserAccountHandler).GetBalance())
	require.NotContains(t, orderBefore, hash)
	require.Equal(t, append(orderBefore, hash), order.GetItems())
	require.Empty(t, owner.GetScheduledIntermediateTxs())
	logsNow, err = json.Marshal(logger.GetAllCurrentLogs())
	require.NoError(t, err)
	require.Equal(t, logsBefore, logsNow)
	require.Equal(t, block.MiniBlockSlice{mb}, owner.GetScheduledMiniBlocks())
	key, err := core.CalculateHash(codec, hasher, h)
	require.NoError(t, err)
	owner.SaveStateIfNeeded(key)
	storer.ClearCache()
	raw, err := storer.Get(key)
	require.NoError(t, err)
	raw = bytes.Clone(raw)
	want := &scheduled.ScheduledSCRs{RootHash: after, GasAndFees: &fee, ScheduledMiniBlocks: block.MiniBlockSlice{mb}}
	require.NoError(t, want.SetTransactionHandlersMap(owner.GetScheduledIntermediateTxs()))
	encoded, err := codec.Marshal(want)
	require.NoError(t, err)
	require.Equal(t, encoded, raw)

	type snapshot struct {
		User, Peer, Proposal, Scheduled, Record        []byte
		UserJournal, PeerJournal, ProposalJournal      int
		Fees                                           scheduled.GasAndFees
		Order, Transactions, Results, MiniBlocks, Logs []byte
	}
	snap := func() []byte {
		t.Helper()
		ur, err := user.RootHash()
		require.NoError(t, err)
		pr, err := peer.RootHash()
		require.NoError(t, err)
		prop, err := proposal.RootHash()
		require.NoError(t, err)
		record, err := storer.Get(key)
		require.NoError(t, err)
		s := snapshot{User: ur, Peer: pr, Proposal: prop, UserJournal: user.JournalLen(), PeerJournal: peer.JournalLen(), ProposalJournal: proposal.JournalLen(), Scheduled: owner.GetScheduledRootHash(), Record: record, Fees: owner.GetScheduledGasAndFees()}
		s.Order, err = json.Marshal(order.GetItems())
		require.NoError(t, err)
		s.Transactions, err = json.Marshal(queue.GetScheduledTxs())
		require.NoError(t, err)
		s.Results, err = json.Marshal(owner.GetScheduledIntermediateTxs())
		require.NoError(t, err)
		s.MiniBlocks, err = json.Marshal(owner.GetScheduledMiniBlocks())
		require.NoError(t, err)
		s.Logs, err = json.Marshal(logger.GetAllCurrentLogs())
		require.NoError(t, err)
		data, err := json.Marshal(s)
		require.NoError(t, err)
		return data
	}
	control := snap()
	require.Equal(t, peerBefore, func() []byte { r, e := peer.RootHash(); require.NoError(t, e); return r }())
	require.Zero(t, peer.JournalLen())
	observed, err := owner.GetScheduledRootHashForHeader(key)
	require.NoError(t, err)
	require.Equal(t, after, observed)
	require.Equal(t, control, snap())
	absent, err = owner.GetScheduledRootHashForHeader(emptyKey)
	require.EqualError(t, err, emptyErr.Error())
	require.IsType(t, emptyErr, err)
	require.Nil(t, absent)
	require.Equal(t, control, snap())
	err = owner.RollBackToBlock(emptyKey)
	require.EqualError(t, err, emptyErr.Error())
	require.IsType(t, emptyErr, err)
	require.Equal(t, control, snap())
	// Replace the current scheduler state through the same native owner
	// without replacing its retained checkpoint or changing account state.
	// The prior empty scheduled state has a different root, fees and miniblocks.
	owner.SetScheduledInfo(&process.ScheduledInfo{
		RootHash:   bytes.Clone(before),
		GasAndFees: process.GetZeroGasAndFees(),
	})
	require.Equal(t, before, owner.GetScheduledRootHash())
	require.NotEqual(t, after, owner.GetScheduledRootHash())
	require.Equal(t, process.GetZeroGasAndFees(), owner.GetScheduledGasAndFees())
	require.NotEqual(t, fee, owner.GetScheduledGasAndFees())
	require.Empty(t, owner.GetScheduledMiniBlocks())
	require.Empty(t, owner.GetScheduledIntermediateTxs())
	retained, err := storer.Get(key)
	require.NoError(t, err)
	require.Equal(t, raw, retained)
	distinct := snap()
	require.NotEqual(t, control, distinct, "the target checkpoint is not the current scheduled state")
	t.Logf("CSTATE-SCHEDULED-DISTINCT %x", hasher.Compute(string(distinct)))
	require.NoError(t, owner.RollBackToBlock(key))
	require.Equal(t, control, snap())
	require.Equal(t, after, owner.GetScheduledRootHash())
	require.Equal(t, fee, owner.GetScheduledGasAndFees())
	require.Equal(t, block.MiniBlockSlice{mb}, owner.GetScheduledMiniBlocks())
	t.Logf("CSTATE-SCHEDULED-JOURNAL %x", hasher.Compute(string(control)))
}
