package preprocess

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Restoring ordinary cross-shard token SCRs preserves their exact transaction
// data and cache coordinates; unrelated miniblocks are not restored.
func TestQualF4StdOrdinaryTokenSCRRestore(t *testing.T) {
	first := &smartContractResult.SmartContractResult{Nonce: 3, Value: big.NewInt(0), SndAddr: []byte("issuer"), RcvAddr: []byte("holder"), Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
	second := &smartContractResult.SmartContractResult{Nonce: 4, Value: big.NewInt(0), SndAddr: []byte("issuer"), RcvAddr: []byte("holder"), Data: []byte("ESDTTransfer@53414d504c452d616263646566@09")}
	want := map[string]*smartContractResult.SmartContractResult{"first": first, "second": second}
	for _, unavailable := range []bool{false, true} {
		name := "stored"
		if unavailable {
			name = "unavailable"
		}
		t.Run(name, func(t *testing.T) {
			pool := dataRetrieverMock.NewPoolsHolderMock()
			got := map[string]*smartContractResult.SmartContractResult{}
			pool.SetUnsignedTransactions(&testscommon.ShardedDataStub{AddDataCalled: func(key []byte, value interface{}, _ int, id string) {
				require.Equal(t, process.ShardCacherIdentifier(1, 0), id)
				got[string(key)] = value.(*smartContractResult.SmartContractResult)
			}})
			args := createDefaultSmartContractProcessorArgs(pool)
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.CurrentShard = 0
			args.ShardCoordinator = shards
			raw := map[string][]byte{}
			for key, value := range want {
				b, err := args.Marshalizer.Marshal(value)
				require.NoError(t, err)
				raw[key] = b
			}
			failure := errors.New("ordinary token SCR storage unavailable")
			args.Store = &storageStubs.ChainStorerStub{GetAllCalled: func(unit dataRetriever.UnitType, keys [][]byte) (map[string][]byte, error) {
				require.Equal(t, dataRetriever.UnsignedTransactionUnit, unit)
				require.Equal(t, [][]byte{[]byte("first"), []byte("second")}, keys)
				if unavailable {
					return nil, failure
				}
				return raw, nil
			}}
			processor, err := NewSmartContractResultPreprocessor(args)
			require.NoError(t, err)
			mb := &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 0, Type: block.SmartContractResultBlock, TxHashes: [][]byte{[]byte("first"), []byte("second")}}
			body := &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.TxBlock}, mb}}
			var restoredMB *block.MiniBlock
			count, err := processor.RestoreBlockDataIntoPools(body, &cache.CacherStub{PutCalled: func(_ []byte, val interface{}, _ int) bool {
				restoredMB = val.(*block.MiniBlock)
				return false
			}})
			if unavailable {
				require.ErrorIs(t, err, failure)
				require.Zero(t, count)
				require.Empty(t, got)
				require.Nil(t, restoredMB)
				return
			}
			require.NoError(t, err)
			require.Equal(t, 2, count)
			require.Equal(t, want, got)
			require.Same(t, mb, restoredMB)
		})
	}
}

// When a received miniblock has ordinary token results, the processor must
// preserve their order and return the exact completed prefix if a result is
// unavailable or cannot be processed.
func TestQualF4StdOrdinaryTokenSCRMiniBlock(t *testing.T) {
	for _, scenario := range []string{"complete", "missing", "time-expired", "processor-error"} {
		t.Run(scenario, func(t *testing.T) {
			first := &smartContractResult.SmartContractResult{Nonce: 3, Value: big.NewInt(0), SndAddr: []byte("issuer"), RcvAddr: []byte("holder"), Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
			second := &smartContractResult.SmartContractResult{Nonce: 4, Value: big.NewInt(0), SndAddr: []byte("issuer"), RcvAddr: []byte("holder"), Data: []byte("ESDTTransfer@53414d504c452d616263646566@09")}
			pool := dataRetrieverMock.NewPoolsHolderMock()
			pool.SetUnsignedTransactions(&testscommon.ShardedDataStub{
				ShardDataStoreCalled: func(id string) storage.Cacher {
					require.Equal(t, process.ShardCacherIdentifier(1, 0), id)
					return &cache.CacherStub{PeekCalled: func(key []byte) (interface{}, bool) {
						if string(key) == "first" {
							return first, true
						}
						return nil, false
					}}
				},
				SearchFirstDataCalled: func(key []byte) (interface{}, bool) {
					require.Equal(t, []byte("second"), key)
					if scenario == "missing" {
						return nil, false
					}
					return second, true
				},
			})
			args := createDefaultSmartContractProcessorArgs(pool)
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.CurrentShard = 0
			args.ShardCoordinator = shards
			var seen []*smartContractResult.SmartContractResult
			failure := errors.New("ordinary token SCR processing unavailable")
			args.ScrProcessor = &testscommon.TxProcessorMock{ProcessSmartContractResultCalled: func(scr *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
				seen = append(seen, scr)
				if scenario == "processor-error" && scr == second {
					return vmcommon.ExecutionFailed, failure
				}
				return vmcommon.Ok, nil
			}}
			p, err := NewSmartContractResultPreprocessor(args)
			require.NoError(t, err)
			mb := &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 0, Type: block.SmartContractResultBlock, TxHashes: [][]byte{[]byte("first"), []byte("second")}}
			haveTimeCalls := 0
			haveTime := func() bool {
				haveTimeCalls++
				return scenario != "time-expired" || haveTimeCalls <= 3
			}
			var reverted [][]byte
			info := &testscommon.PreProcessorExecutionInfoHandlerMock{RevertProcessedTxsResultsCalled: func(hashes [][]byte, _ []byte) { reverted = append(reverted, hashes...) }}
			hashes, index, mustRevert, err := p.ProcessMiniBlock(mb, haveTime, haveAdditionalTimeFalse, false, false, -1, info, process.GasProcessingPolicy{})
			switch scenario {
			case "complete":
				require.NoError(t, err)
				require.Equal(t, []*smartContractResult.SmartContractResult{first, second}, seen)
				require.Equal(t, 1, index)
				require.False(t, mustRevert)
				require.Empty(t, hashes)
				require.Empty(t, reverted)
			case "missing":
				require.ErrorIs(t, err, process.ErrNilSmartContractResult)
				require.Empty(t, seen)
				require.Equal(t, -1, index)
				require.False(t, mustRevert)
				require.Empty(t, hashes)
			case "time-expired":
				require.ErrorIs(t, err, process.ErrTimeIsOut)
				require.Equal(t, []*smartContractResult.SmartContractResult{first}, seen)
				require.Equal(t, 0, index)
				require.True(t, mustRevert)
				require.Equal(t, [][]byte{[]byte("first")}, hashes)
			case "processor-error":
				require.ErrorIs(t, err, failure)
				require.Equal(t, []*smartContractResult.SmartContractResult{first, second}, seen)
				require.Equal(t, 0, index)
				require.True(t, mustRevert)
				require.Equal(t, [][]byte{[]byte("first")}, hashes)
				require.Equal(t, [][]byte{[]byte("second")}, reverted)
			}
		})
	}
}
