package coordinator

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/stretchr/testify/require"
)

// Read a preconstructed ordinary reporting collection. Optional entries
// without a report are not synthesized; no processing or dispatch is done.
func TestQualSP218Z4Broad5OrdinaryInterimReportReadback(t *testing.T) {
	report := &block.MiniBlock{Type: block.ReceiptBlock, TxHashes: [][]byte{[]byte("ordinary receipt")}}
	tc := &transactionCoordinator{
		keysInterimProcs: []block.Type{block.SmartContractResultBlock, block.ReceiptBlock, block.RewardsBlock},
		interimProcessors: map[block.Type]process.IntermediateTransactionHandler{
			block.SmartContractResultBlock: &mock.IntermediateTransactionHandlerMock{
				GetCreatedInShardMiniBlockCalled: func() *block.MiniBlock { return nil },
			},
			block.ReceiptBlock: &mock.IntermediateTransactionHandlerMock{
				GetCreatedInShardMiniBlockCalled:  func() *block.MiniBlock { return report },
				GetNumOfCrossInterMbsAndTxsCalled: func() (int, int) { return 2, 3 },
			},
		},
	}
	require.Equal(t, []*block.MiniBlock{report}, tc.GetCreatedInShardMiniBlocks())
	miniBlocks, txs := tc.GetNumOfCrossInterMbsAndTxs()
	require.Equal(t, 2, miniBlocks)
	require.Equal(t, 3, txs)
}
