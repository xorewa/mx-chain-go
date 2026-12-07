package postprocess

import (
	"bytes"
	"math/big"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// Ordinary result-store component: valid local refund and outgoing ordinary
// token delivery results, with native result keys, order, miniblocks and
// serialized persistence. This fixture starts at result publication.
func TestQualF4StdOrdinaryResultStoreOrderAndReadback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		keepOrder bool
	}{{"hash-order", false}, {"execution-order", true}} {
		t.Run(tc.name, func(t *testing.T) {
			codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
			require.NoError(t, err)
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31] & 1) }
			addr := func(tag byte, shard byte) []byte {
				address := bytes.Repeat([]byte{tag}, 32)
				address[31] = shard
				return address
			}
			source, local, remote := addr(2, 0), addr(3, 0), addr(4, 1)
			original := hasher.Compute("ordinary original")
			results := []*smartContractResult.SmartContractResult{
				{Nonce: 7, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote, PrevTxHash: original, OriginalTxHash: original, GasLimit: 100, GasPrice: 2, Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")},
				{Nonce: 8, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote, PrevTxHash: original, OriginalTxHash: original, GasLimit: 100, GasPrice: 2, Data: []byte("ESDTTransfer@53414d504c452d616263646566@03")},
				{Nonce: 9, Value: big.NewInt(40), SndAddr: source, RcvAddr: local, PrevTxHash: original, OriginalTxHash: original, GasPrice: 2},
			}
			hashes := make([][]byte, len(results))
			raw := make(map[string][]byte, len(results))
			for i, result := range results {
				hashes[i], err = core.CalculateHash(codec, hasher, result)
				require.NoError(t, err)
				raw[string(hashes[i])], err = codec.Marshal(result)
				require.NoError(t, err)
			}
			if bytes.Compare(hashes[0], hashes[1]) < 0 {
				hashes[0], hashes[1] = hashes[1], hashes[0]
				results[0], results[1] = results[1], results[0]
			}
			require.Greater(t, bytes.Compare(hashes[0], hashes[1]), 0)
			pool := dataPool.NewCurrentBlockTransactionsPool()
			order := ordering.NewOrderedCollection()
			persisted := make(map[string][]byte)
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			if tc.keepOrder {
				flags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag)
			}
			resultStore, err := NewIntermediateResultsProcessor(ArgsNewIntermediateResultsProcessor{
				Hasher: hasher, Marshalizer: codec, Coordinator: shards, PubkeyConv: converter,
				Store: &storageMock.ChainStorerStub{PutCalled: func(unit dataRetriever.UnitType, hash, value []byte) error {
					require.Equal(t, dataRetriever.UnsignedTransactionUnit, unit)
					require.NotContains(t, persisted, string(hash))
					persisted[string(hash)] = bytes.Clone(value)
					return nil
				}},
				BlockType: block.SmartContractResultBlock, CurrTxs: pool,
				EconomicsFee: &economicsmocks.EconomicsHandlerMock{
					MaxGasLimitPerMiniBlockForSafeCrossShardCalled: func() uint64 { return 1000 },
				},
				EnableEpochsHandler: flags, TxExecutionOrderHandler: order,
			})
			require.NoError(t, err)
			resultStore.InitProcessedResults(original, nil)
			toPublish := make([]data.TransactionHandler, len(results))
			for i, result := range results {
				toPublish[i] = result
			}
			require.NoError(t, resultStore.AddIntermediateTransactions(toPublish, original))
			require.Equal(t, hashes, order.GetItems())
			stored := resultStore.GetAllCurrentFinishedTxs()
			require.Len(t, stored, len(results))
			for i, hash := range hashes {
				require.Equal(t, results[i], stored[string(hash)])
			}

			mbs := resultStore.CreateAllInterMiniBlocks()
			require.Len(t, mbs, 2)
			require.Equal(t, []uint32{0, 1}, []uint32{mbs[0].ReceiverShardID, mbs[1].ReceiverShardID})
			require.Equal(t, [][]byte{hashes[2]}, mbs[0].TxHashes)
			expectedRemote := append([][]byte(nil), hashes[:2]...)
			if !tc.keepOrder {
				sort.Slice(expectedRemote, func(i, j int) bool { return bytes.Compare(expectedRemote[i], expectedRemote[j]) < 0 })
			}
			require.Equal(t, expectedRemote, mbs[1].TxHashes)
			for _, mb := range mbs {
				require.Equal(t, uint32(0), mb.SenderShardID)
				require.Equal(t, block.SmartContractResultBlock, mb.Type)
			}
			require.Equal(t, mbs[0], resultStore.GetCreatedInShardMiniBlock())

			for i, hash := range hashes {
				cached, err := pool.GetTx(hash)
				require.NoError(t, err)
				require.Equal(t, results[i], cached)
			}
			broadcast, err := resultStore.CreateMarshalledData(expectedRemote)
			require.NoError(t, err)
			require.Len(t, broadcast, len(expectedRemote))
			for i, hash := range expectedRemote {
				require.Equal(t, raw[string(hash)], broadcast[i])
			}

			resultStore.SaveCurrentIntermediateTxToStorage()
			require.Equal(t, raw, persisted)
			for i, hash := range hashes {
				decoded := &smartContractResult.SmartContractResult{}
				require.NoError(t, codec.Unmarshal(decoded, persisted[string(hash)]))
				require.Equal(t, results[i], decoded)
			}
		})
	}
}
