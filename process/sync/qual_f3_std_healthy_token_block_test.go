package sync_test

import (
	"bytes"
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/sync"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

// Healthy ordinary legacy synchronization hands the already-available next
// miniblock, including the actual ordinary transfer's hash, to processing and
// commit in order. No competing headers, rollback or proof manipulation.
func TestQualF3StdHealthyLocalTokenBlock(t *testing.T) {
	t.Run("available by nonce", func(t *testing.T) { checkQualF3StdHealthyLocalTokenBlock(t, false) })
	t.Run("available by notarized hash", func(t *testing.T) { checkQualF3StdHealthyLocalTokenBlock(t, true) })
}

func checkQualF3StdHealthyLocalTokenBlock(t *testing.T, knownHash bool) {
	t.Helper()
	args := CreateShardBootstrapMockArguments()
	current := &block.Header{Nonce: 2, Round: 2, RootHash: []byte("ordinary-current-root")}
	currentHash, err := core.CalculateHash(args.Marshalizer, args.Hasher, current)
	require.NoError(t, err)
	transfer := &transaction.Transaction{Nonce: 1, SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), GasLimit: 10000, GasPrice: 1, Value: big.NewInt(0), Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
	txHash, err := core.CalculateHash(args.Marshalizer, args.Hasher, transfer)
	require.NoError(t, err)
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{txHash}}
	mbHash, err := core.CalculateHash(args.Marshalizer, args.Hasher, mb)
	require.NoError(t, err)
	next := &block.Header{Nonce: 3, Round: 3, PrevHash: currentHash, RootHash: []byte("ordinary-next-root"), BlockBodyType: block.TxBlock, TxCount: 1,
		MiniBlockHeaders: []block.MiniBlockHeader{{Hash: mbHash, Type: block.TxBlock, TxCount: 1}},
	}
	nextHash, err := core.CalculateHash(args.Marshalizer, args.Hasher, next)
	require.NoError(t, err)
	args.ChainHandler = &testscommon.ChainHandlerStub{
		GetCurrentBlockHeaderCalled:     func() data.HeaderHandler { return current },
		GetCurrentBlockHeaderHashCalled: func() []byte { return currentHash },
		GetCurrentBlockRootHashCalled:   func() []byte { return current.RootHash },
	}
	fork := setupForkDetector(next.Nonce).(*mock.ForkDetectorMock)
	if knownHash {
		fork.GetNotarizedHeaderHashCalled = func(nonce uint64) []byte {
			if nonce == next.Nonce {
				return nextHash
			}
			return nil
		}
	}
	args.ForkDetector = fork
	args.PoolsHolder = setupPoolsDirectHashMapping(headerAndHash{header: current, hash: currentHash}, headerAndHash{header: next, hash: nextHash})
	args.MiniblocksProvider = &mock.MiniBlocksProviderStub{GetMiniBlocksFromPoolCalled: func(hashes [][]byte) ([]*block.MiniblockAndHash, [][]byte) {
		require.Equal(t, [][]byte{mbHash}, hashes)
		return []*block.MiniblockAndHash{{Miniblock: mb, Hash: mbHash}}, nil
	}}
	var stages []string
	pools := args.PoolsHolder.(*dataRetrieverMock.PoolsHolderStub)
	pools.TransactionsCalled = func() dataRetriever.ShardedDataCacherNotifier {
		return &testscommon.ShardedDataStub{OnExecutedBlockCalled: func(header data.HeaderHandler, root []byte) error {
			require.Same(t, current, header)
			require.Equal(t, current.RootHash, root)
			stages = append(stages, "prepare")
			return nil
		}}
	}
	checkBlock := func(header data.HeaderHandler, body data.BodyHandler) {
		require.Same(t, next, header)
		require.Equal(t, []*block.MiniBlock{mb}, body.(*block.Body).MiniBlocks)
	}
	args.BlockProcessor = &testscommon.BlockProcessorStub{
		ProcessBlockCalled: func(header data.HeaderHandler, body data.BodyHandler, haveTime func() time.Duration) error {
			checkBlock(header, body)
			require.NotNil(t, haveTime)
			stages = append(stages, "process")
			return nil
		},
		ProcessScheduledBlockCalled: func(header data.HeaderHandler, body data.BodyHandler, _ func() time.Duration) error {
			checkBlock(header, body)
			stages = append(stages, "scheduled")
			return nil
		},
		CommitBlockCalled: func(header data.HeaderHandler, body data.BodyHandler) error {
			checkBlock(header, body)
			stages = append(stages, "commit")
			return nil
		},
	}
	bootstrap, err := sync.NewShardBootstrap(args)
	require.NoError(t, err)
	require.NoError(t, bootstrap.SyncBlock(context.Background()))
	require.Equal(t, []string{"prepare", "process", "scheduled", "commit"}, stages)
}
