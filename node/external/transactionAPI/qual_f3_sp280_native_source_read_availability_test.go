package transactionAPI

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// The native store returns ordinary valid records both times. A temporarily
// unavailable observation decoder cannot return even partial source DATA;
// an ordinary readback when it is available again retains the exact record.
// No invalid protected record, operation or authority is involved.
func TestQualF3SP280OrdinaryNativeResultReadDecoderAvailability(t *testing.T) {
	const epoch = uint32(7)
	const round = uint64(11)
	mar, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32)
	original := h.Compute("ordinary source")
	scr := &smartContractResult.SmartContractResult{Value: big.NewInt(7), SndAddr: sender,
		RcvAddr: receiver, OriginalTxHash: original, PrevTxHash: h.Compute("ordinary previous")}
	rec := &receipt.Receipt{Value: big.NewInt(12), SndAddr: sender, TxHash: original, Data: []byte("ordinary data")}
	scrRaw, err := mar.Marshal(scr)
	require.NoError(t, err)
	recRaw, err := mar.Marshal(rec)
	require.NoError(t, err)
	scrKey, receiptKey := h.Compute(string(scrRaw)), h.Compute(string(recRaw))
	raw := map[string][]byte{string(scrKey): scrRaw, string(receiptKey): recRaw}

	available := false
	unavailable := errors.New("ordinary presentation decoder unavailable")
	args := createMockArgAPITransactionProcessor()
	args.Marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: mar.Marshal,
		UnmarshalCalled: func(value interface{}, data []byte) error {
			if !available {
				return unavailable
			}
			return mar.Unmarshal(value, data)
		}}
	args.EnableRoundsHandler = &testscommon.EnableRoundsHandlerStub{}
	args.StorageService = &storageStubs.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		require.Equal(t, dataRetriever.UnsignedTransactionUnit, unit)
		return &storageStubs.StorerStub{GetFromEpochCalled: func(key []byte, sourceEpoch uint32) ([]byte, error) {
			require.Equal(t, epoch, sourceEpoch)
			require.Contains(t, raw, string(key))
			return bytes.Clone(raw[string(key)]), nil
		}}, nil
	}}
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	owner := proc.transactionResultsProcessor
	unreadSCR, err := owner.getScrFromStorage(scrKey, epoch)
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, nativeResultRead[*smartContractResult.SmartContractResult]{}, unreadSCR)
	unreadReceipt, err := owner.getReceiptFromStorage(receiptKey, epoch, round)
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, nativeResultRead[*transaction.ApiReceipt]{}, unreadReceipt)

	available = true
	gotSCR, err := owner.getScrFromStorage(scrKey, epoch)
	require.NoError(t, err)
	require.Equal(t, nativeResultReadLocation{unit: dataRetriever.UnsignedTransactionUnit, epoch: epoch, lookupKey: scrKey}, gotSCR.location)
	require.Equal(t, scr, gotSCR.value)
	gotReceipt, err := owner.getReceiptFromStorage(receiptKey, epoch, round)
	require.NoError(t, err)
	require.Equal(t, nativeResultReadLocation{unit: dataRetriever.UnsignedTransactionUnit, epoch: epoch, lookupKey: receiptKey}, gotReceipt.location)
	require.Equal(t, rec.Value, gotReceipt.value.Value)
}
