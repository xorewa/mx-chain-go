package preprocess

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/stretchr/testify/require"
)

// New ordinary scheduled-token failures are separated from the remaining
// miniblocks, without discarding successful transactions or carrying over old
// failures from the previous execution round.
func TestQualF4StdScheduledOrdinaryTokenResults(t *testing.T) {
	makeTx := func(nonce uint64) *transaction.Transaction {
		return &transaction.Transaction{Nonce: nonce, SndAddr: []byte("sender"), RcvAddr: []byte("receiver"), Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
	}
	firstFailed, lastFailed, prior := makeTx(1), makeTx(3), makeTx(9)
	scheduled := &scheduledTxsExecution{
		shardCoordinator: &mock.ShardCoordinatorStub{SameShardCalled: func(_, _ []byte) bool { return false }},
		scheduledMbs: block.MiniBlockSlice{
			{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("first"), []byte("successful"), []byte("last")}},
			{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 2, TxHashes: [][]byte{[]byte("only-failed")}},
		},
	}
	onlyFailed := makeTx(4)
	before := map[block.Type]map[string]data.TransactionHandler{block.InvalidBlock: {"prior": prior}}
	after := map[block.Type]map[string]data.TransactionHandler{
		block.InvalidBlock: {"prior": prior, "first": firstFailed, "last": lastFailed, "only-failed": onlyFailed},
	}

	scheduled.computeScheduledIntermediateTxs(before, after)

	require.Equal(t, map[block.Type][]data.TransactionHandler{block.InvalidBlock: {firstFailed, lastFailed, onlyFailed}}, scheduled.GetScheduledIntermediateTxs())
	require.Equal(t, block.MiniBlockSlice{
		{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("successful")}},
	}, scheduled.GetScheduledMiniBlocks())
}
