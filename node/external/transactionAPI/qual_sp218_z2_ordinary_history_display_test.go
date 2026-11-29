package transactionAPI

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/stretchr/testify/require"
)

// Distinct from the inherited populated-field test: the block type label is
// asserted and optional metadata remains empty, without losing the report's
// pre-existing descriptive fields. No history repository is accessed.
func TestQualSP218Z2OrdinaryHistoryDisplay(t *testing.T) {
	t.Parallel()
	report := &transaction.ApiTransactionResult{Hash: "display-item", Value: "125"}
	meta := &dblookupext.MiniblockMetadata{
		Type: int32(block.SmartContractResultBlock), Epoch: 12, Round: 301,
		MiniblockHash: []byte{0, 0x7f}, SourceShardID: 1, DestinationShardID: 2,
		HeaderNonce: 300, HeaderHash: []byte{0x12, 0x34},
	}
	got := putMiniblockFieldsInTransaction(report, meta)
	require.Same(t, report, got)
	want := &transaction.ApiTransactionResult{
		Hash: "display-item", Value: "125", Epoch: 12, Round: 301,
		MiniBlockType: "SmartContractResultBlock", MiniBlockHash: "007f",
		SourceShard: 1, DestinationShard: 2, BlockNonce: 300, BlockHash: "1234",
	}
	require.Equal(t, want, got)
}
