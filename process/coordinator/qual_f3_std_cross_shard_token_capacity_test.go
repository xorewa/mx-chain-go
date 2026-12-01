package coordinator

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/processedMb"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// Healthy ordinary incoming miniblocks respect capacity and retain execution
// progress. The coordinator reports an execution-provider failure without
// publishing a successful miniblock and asks storage to restore its snapshot.
func TestQualF3StdCrossShardTokenCapacity(t *testing.T) {
	unavailable := errors.New("ordinary execution storage unavailable")
	for _, tcse := range []struct {
		name       string
		full, fail bool
	}{
		{"capacity reached", true, false},
		{"normal completion", false, false},
		{"execution storage unavailable", false, true},
	} {
		t.Run(tcse.name, func(t *testing.T) {
			ph := dataRetrieverMock.NewPoolsHolderMock()
			coord, err := createMockTransactionCoordinatorForProposalTests(ph)
			require.NoError(t, err)
			self := coord.shardCoordinator.SelfId()
			senderShard := (self + 1) % 5
			tx := &transaction.Transaction{Nonce: 7, SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), Value: big.NewInt(0), GasPrice: 1, GasLimit: 1000, Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
			tx.SndAddr[31], tx.RcvAddr[31] = byte(senderShard), byte(self)
			txHash, err := core.CalculateHash(coord.marshalizer, coord.hasher, tx)
			require.NoError(t, err)
			mb := &block.MiniBlock{SenderShardID: senderShard, ReceiverShardID: self, Type: block.TxBlock, TxHashes: [][]byte{txHash}}
			mbHash, err := core.CalculateHash(coord.marshalizer, coord.hasher, mb)
			require.NoError(t, err)
			hdr := &block.Header{Nonce: 3, Round: 5, ShardID: self, MiniBlockHeaders: []block.MiniBlockHeader{{Hash: mbHash, Type: block.TxBlock, SenderShardID: senderShard, ReceiverShardID: self, TxCount: 1}}}
			info := []*data.MiniBlockInfo{{Hash: mbHash, SenderShardID: senderShard, Round: 5}}
			requester := &preprocMocks.BlockDataRequesterStub{
				GetFinalCrossMiniBlockInfoAndRequestMissingCalled: func(h data.HeaderHandler) []*data.MiniBlockInfo { require.Same(t, hdr, h); return info },
			}
			coord.blockDataRequester, coord.blockDataRequesterProposal = requester, requester
			coord.dataPool = ph
			_ = ph.MiniBlocks().Put(mbHash, mb, mb.Size())
			coord.blockSizeComputation = &testscommon.BlockSizeComputationStub{
				IsMaxBlockSizeReachedCalled: func(n, m int) bool { return tcse.full },
			}
			reads, processed, restores := 0, 0, 0
			coord.accounts = &stateMock.AccountsStub{
				JournalLenCalled:       func() int { return 11 },
				RevertToSnapshotCalled: func(i int) error { require.Equal(t, 11, i); restores++; return nil },
			}
			coord.preProcExecution.txPreProcessors[block.TxBlock] = &preprocMocks.PreProcessorMock{
				GetTransactionsAndRequestMissingForMiniBlockCalled: func(m *block.MiniBlock) ([]data.TransactionHandler, int) {
					require.Equal(t, mb, m)
					reads++
					return []data.TransactionHandler{tx}, 0
				},
				ProcessMiniBlockCalled: func(m *block.MiniBlock, _ func() bool, _ func() bool, scheduled, partial bool, last int, _ process.PreProcessorExecutionInfoHandler) ([][]byte, int, bool, error) {
					processed++
					require.Equal(t, mb, m)
					require.False(t, scheduled)
					require.Equal(t, -1, last)
					if tcse.fail {
						return nil, -1, true, unavailable
					}
					return nil, 0, false, nil
				},
			}
			progress := map[string]*processedMb.ProcessedMiniBlockInfo{}
			mbs, n, complete, err := coord.CreateMbsAndProcessCrossShardTransactionsDstMe(hdr, progress, func() bool { return true }, func() bool { return false }, false, false, process.GasProcessingPolicy{})
			require.NoError(t, err)
			if tcse.full {
				require.Empty(t, mbs)
				require.Zero(t, n)
				require.False(t, complete)
				require.Zero(t, reads)
				require.Zero(t, processed)
				require.Zero(t, restores)
				added, pending, count, all, missing, err := coord.CreateMbsCrossShardDstMe(hdr, progress)
				require.NoError(t, err)
				require.Empty(t, added)
				require.Empty(t, pending)
				require.Zero(t, count)
				require.False(t, all)
				require.False(t, missing)
				return
			}
			require.Equal(t, 1, reads)
			require.Equal(t, 1, processed)
			if tcse.fail {
				require.Empty(t, mbs)
				require.Zero(t, n)
				require.False(t, complete)
				require.Equal(t, 1, restores)
				require.False(t, progress[string(mbHash)].FullyProcessed)
				require.Equal(t, int32(-1), progress[string(mbHash)].IndexOfLastTxProcessed)
				return
			}
			require.Equal(t, block.MiniBlockSlice{mb}, mbs)
			require.Equal(t, uint32(1), n)
			require.True(t, complete)
			require.Zero(t, restores)
			require.True(t, progress[string(mbHash)].FullyProcessed)
			require.Equal(t, int32(0), progress[string(mbHash)].IndexOfLastTxProcessed)
			// Retry after the actual successful coordinator execution must
			// not dispatch the same transaction a second time.
			mbs, n, complete, err = coord.CreateMbsAndProcessCrossShardTransactionsDstMe(hdr, progress, func() bool { return true }, func() bool { return false }, false, false, process.GasProcessingPolicy{})
			require.NoError(t, err)
			require.Empty(t, mbs)
			require.Zero(t, n)
			require.True(t, complete)
			require.Equal(t, 1, reads)
			require.Equal(t, 1, processed)
		})
	}
}
