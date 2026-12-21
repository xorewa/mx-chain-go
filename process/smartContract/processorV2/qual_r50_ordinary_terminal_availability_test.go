package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// A genuine ordinary result is not a terminal publication. The native
// baseline constructor and codec are real; none of the terminal authority
// or resource collaborators is installed or emulated.
func TestQualR50OrdinaryResultNotDestinationSettlement(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	sc.argsParser = smartContract.NewArgumentParser()
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	local, remote := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{1}, 32)
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, Value: big.NewInt(0), GasLimit: 100, GasPrice: 2, Nonce: 7}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 5}
	baseline, err := sc.nativeDestinationSettlementBaseline(tx, hash, out, 10)
	require.NoError(t, err)
	raw, err := sc.marshalizer.Marshal(baseline)
	require.NoError(t, err)
	root, err := db.RootHash()
	require.NoError(t, err)
	forwards, fees, logs := 0, 0, 0
	sc.scrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error { forwards++; return nil }}
	sc.txFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(*big.Int, *big.Int, []byte) { fees++ }}
	sc.txLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error { logs++; return nil }}
	ordinary := *baseline
	ordinary.Data = []byte("claimReward")
	require.ErrorIs(t, sc.publishNativeDestinationSettlement(tx, hash, out, raw, &ordinary, 10, 0), vm.ErrDRWAExecution)
	require.Equal(t, []byte("claimReward"), ordinary.Data)
	// An unavailable encoder must also refuse before any publisher runs.
	codec := sc.marshalizer
	unavailable := errors.New("ordinary result encoder unavailable")
	sc.marshalizer = &marshallerMock.MarshalizerStub{
		MarshalCalled:   func(interface{}) ([]byte, error) { return nil, unavailable },
		UnmarshalCalled: codec.Unmarshal,
	}
	require.ErrorIs(t, sc.publishNativeDestinationSettlement(tx, hash, out, raw, &ordinary, 10, 0), vm.ErrDRWAExecution)
	sc.marshalizer = codec
	require.Equal(t, []byte("claimReward"), ordinary.Data)
	require.Zero(t, forwards)
	require.Zero(t, fees)
	require.Zero(t, logs)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}

// Native gas economics has an independent refusal before the private
// completion callback. Use an ordinary FT invocation and an actual
// post-payment account snapshot, without creating any authorization or
// protected record. The gas refusal must not publish or alter the account.
func TestQualR50NativeCompletionOrdinaryExcessGasRefusal(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	sc.argsParser = smartContract.NewArgumentParser()
	var err error
	sc.esdtTransferParser, err = parsers.NewESDTTransferParser(sc.marshalizer)
	require.NoError(t, err)
	sc.txTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
	}}
	sc.economicsFee = &economicsmocks.EconomicsHandlerMock{MaxGasHigherFactorAcceptedCalled: func() uint64 { return 10 }}
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	payer, recipient := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32)
	acc, err := db.LoadAccount(payer)
	require.NoError(t, err)
	user := acc.(state.UserAccountHandler)
	require.NoError(t, user.AddToBalance(big.NewInt(900)))
	user.IncreaseNonce(2)
	require.NoError(t, db.SaveAccount(user))
	root, err := db.Commit()
	require.NoError(t, err)
	tx := &transaction.Transaction{SndAddr: payer, RcvAddr: recipient, Value: new(big.Int), GasLimit: 100, GasPrice: 1, Nonce: 1}
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer, RecipientAddr: recipient, VMInput: vmcommon.VMInput{CallerAddr: payer, CallValue: new(big.Int), CallType: vmData.DirectCall, GasProvided: 80, Arguments: [][]byte{[]byte("ORD-abcdef"), {1}}}}
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 79}
	complete := 0
	// BLOCKABORT H4: excess gas is a public refusal of the original, not a DRWA execution fault.
	excess := sc.finishNativeHolderDecisionOriginal(tx, nil, input, nil, out, NewFailureContext(), big.NewInt(900), big.NewInt(100), func() error { complete++; return nil })
	require.ErrorIs(t, excess, vm.ErrDRWADirectHolderRefused)
	require.False(t, errors.Is(excess, vm.ErrDRWAExecution))
	require.Zero(t, complete)
	held, err := db.GetExistingAccount(payer)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(900), held.(state.UserAccountHandler).GetBalance())
	require.Equal(t, uint64(2), held.GetNonce())
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
	require.Empty(t, out.Logs)
}

// An allocated but unavailable observation is not a native source receipt.
// The ordinary refund service must not run before source ownership is known.
func TestQualR50CompletionMissingSourceObservation(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{2}, 32), RcvAddr: bytes.Repeat([]byte{4}, 32), Value: new(big.Int), GasLimit: 100}
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	root, err := db.RootHash()
	require.NoError(t, err)
	observation := &nativeTx.LeaseOriginalAuthentication{}
	require.Nil(t, observation.NativeSourceAuthorization())
	require.ErrorIs(t, sc.verifyLocalDRWAOriginalCompletion(tx, nil, out, nil, big.NewInt(0), observation), vm.ErrDRWAExecution)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}
