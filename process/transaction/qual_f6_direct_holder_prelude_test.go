package transaction_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	it "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// State validation uses the real account trie and the existing transaction
// processor's checks. The test economics providers are ordinary native test
// inputs, not DRWA profile prices or independently admitted positive policy.
func TestQualF6DirectHolderNativeStatePrelude(t *testing.T) {
	store := it.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	sender, recipient := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	for _, addr := range [][]byte{sender, recipient} {
		a, err := store.LoadAccount(addr)
		require.NoError(t, err)
		require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(100)))
		require.NoError(t, store.SaveAccount(a))
	}
	coded := bytes.Repeat([]byte{5}, 32)
	account, err := store.LoadAccount(coded)
	require.NoError(t, err)
	account.(state.UserAccountHandler).SetCode([]byte{1})
	require.NoError(t, store.SaveAccount(account))
	_, err = store.Commit()
	require.NoError(t, err)
	args := createArgsForTxProcessor()
	args.Accounts = store
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	args.ArgsParser = smartContract.NewArgumentParser()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.BuiltInFunctionsFlag, common.PenalizedTooMuchGasFlag)
	builtin := true
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		if builtin {
			return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
		}
		return process.MoveBalance, process.MoveBalance, false
	}}
	fee := feeHandlerMock()
	fee.ComputeGasLimitCalled = func(data.TransactionWithFeeHandler) uint64 { return 10 }
	fee.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(30) }
	args.EconomicsFee = fee
	p, err := txproc.NewTxProcessor(args)
	require.NoError(t, err)
	makeTx := func(dst []byte) *transaction.Transaction {
		return &transaction.Transaction{SndAddr: bytes.Clone(sender), RcvAddr: bytes.Clone(dst), Value: big.NewInt(0),
			GasPrice: 1, GasLimit: 100, Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01")}
	}
	makeInput := func(tx *transaction.Transaction) *vmcommon.ContractCallInput {
		h, e := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
		require.NoError(t, e)
		fn, values, e := args.ArgsParser.ParseCallData(string(tx.Data))
		require.NoError(t, e)
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
			CallerAddr: bytes.Clone(tx.SndAddr), CallValue: big.NewInt(0), Arguments: values,
			GasPrice: tx.GasPrice, GasProvided: tx.GasLimit - 10, CurrentTxHash: h, OriginalTxHash: h, PrevTxHash: h,
		}, RecipientAddr: bytes.Clone(tx.RcvAddr), Function: fn}
	}
	root, err := store.RootHash()
	require.NoError(t, err)
	check := func(tx *transaction.Transaction, in *vmcommon.ContractCallInput, want error) {
		t.Helper()
		err := p.CheckDRWADirectHolderPrelude(store, tx, in)
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
		after, e := store.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, after)
		require.Zero(t, store.JournalLen())
	}
	tx := makeTx(recipient)
	input := makeInput(tx)
	check(tx, input, nil)
	check(makeTx(sender), makeInput(makeTx(sender)), nil)
	check(nil, input, process.ErrTransactionNotExecutable)
	check(tx, nil, process.ErrTransactionNotExecutable)
	require.ErrorIs(t, p.CheckDRWADirectHolderPrelude(nil, tx, input), process.ErrTransactionNotExecutable)
	invalid := makeInput(tx)
	invalid.GasProvided++
	check(tx, invalid, process.ErrInvalidVMInputGasComputation)
	invalid = makeInput(tx)
	invalid.Arguments = [][]byte{[]byte("TOKEN-abcdef"), {2}}
	check(tx, invalid, process.ErrTransactionNotExecutable)
	invalid = makeInput(tx)
	invalid.PrevTxHash = nil
	check(tx, invalid, process.ErrTransactionNotExecutable)
	invalid = makeInput(tx)
	invalid.GasLocked = 1
	check(tx, invalid, process.ErrTransactionNotExecutable)
	builtin = false
	check(tx, input, process.ErrTransactionNotExecutable)
	builtin = true
	badAddress := makeTx([]byte{3})
	check(badAddress, makeInput(badAddress), process.ErrTransactionNotExecutable)
	codedTx := makeTx(coded)
	check(codedTx, makeInput(codedTx), process.ErrTransactionNotExecutable)
	missing := makeTx(bytes.Repeat([]byte{4}, 32))
	check(missing, makeInput(missing), state.ErrAccNotFound)
	missing = makeTx(recipient)
	missing.SndAddr = bytes.Repeat([]byte{4}, 32)
	check(missing, makeInput(missing), state.ErrAccNotFound)
	higher := makeTx(recipient)
	higher.Nonce++
	check(higher, makeInput(higher), process.ErrHigherNonceInTransaction)
	fee.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(101) }
	check(tx, input, process.ErrInsufficientFee)
}
