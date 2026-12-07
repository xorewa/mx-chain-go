package postprocess

import (
	"bytes"
	"errors"
	"math/big"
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
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

// A single valid ordinary result is actually in the native workset. The
// optional read's byte budget and local presentation codec availability do
// not change that native workset or establish any execution outcome.
func TestQualF3SP280OrdinaryCurrentResultReadAvailability(t *testing.T) {
	mar, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	unavailable := errors.New("ordinary presentation codec unavailable")
	encodeUnavailable, decodeUnavailable := false, false
	codec := &marshallerMock.MarshalizerStub{
		MarshalCalled: func(value interface{}) ([]byte, error) {
			if encodeUnavailable {
				return nil, unavailable
			}
			return mar.Marshal(value)
		},
		UnmarshalCalled: func(value interface{}, raw []byte) error {
			if decodeUnavailable {
				return unavailable
			}
			return mar.Unmarshal(value, raw)
		},
	}
	owner, err := NewIntermediateResultsProcessor(ArgsNewIntermediateResultsProcessor{
		Hasher: h, Marshalizer: codec, Coordinator: coord, PubkeyConv: converter,
		Store: dataRetriever.NewChainStorer(), BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(),
		EconomicsFee: &economicsmocks.EconomicsHandlerMock{}, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
		TxExecutionOrderHandler: ordering.NewOrderedCollection(),
	})
	require.NoError(t, err)

	scr := &smartContractResult.SmartContractResult{Value: big.NewInt(7), SndAddr: bytes.Repeat([]byte{0x32}, 32),
		RcvAddr: bytes.Repeat([]byte{0x34}, 32), OriginalTxHash: h.Compute("ordinary original"), PrevTxHash: h.Compute("ordinary previous")}
	key, err := core.CalculateHash(mar, h, scr)
	require.NoError(t, err)
	raw, err := mar.Marshal(scr)
	require.NoError(t, err)
	require.NoError(t, owner.AddIntermediateTransactions([]data.TransactionHandler{scr}, scr.OriginalTxHash))
	budget := len(key) + len(raw)
	read := func(limit int, unavailable error) {
		t.Helper()
		got, err := owner.ReadCurrentNativeSCRProductionData(key, limit)
		if unavailable != nil {
			require.ErrorIs(t, err, unavailable)
			require.Equal(t, CurrentNativeSCRProductionData{}, got)
		} else {
			require.NoError(t, err)
			require.Equal(t, key, got.ResultHash)
			require.Equal(t, scr, got.Result)
		}
		require.Equal(t, scr, owner.GetAllCurrentFinishedTxs()[string(key)])
	}

	read(budget, nil)
	read(len(key), process.ErrMissingTransaction)
	read(budget-1, process.ErrMarshalWithoutSuccess)
	encodeUnavailable = true
	read(budget, unavailable)
	encodeUnavailable = false
	decodeUnavailable = true
	read(budget, unavailable)
	decodeUnavailable = false
	read(budget, nil)
}
