package transaction_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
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
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	it "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Check the DRWA read-only direct FT prelude with an unavailable native
// guardian provider. This is a consumer-boundary error control, not a
// reproduction of the upstream guardian-storage restriction. No fault is
// induced in upstream storage and there is no guardian lifecycle transaction.
func TestQualF4SP244DirectPreludeGuardianProviderUnavailable(t *testing.T) {
	store := it.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	sender, recipient, guardianAddr := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	for _, addr := range [][]byte{sender, recipient} {
		acct, err := store.LoadAccount(addr)
		require.NoError(t, err)
		user := acct.(state.UserAccountHandler)
		require.NoError(t, user.AddToBalance(big.NewInt(100)))
		if bytes.Equal(addr, sender) {
			user.SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
		}
		require.NoError(t, store.SaveAccount(user))
	}
	root, err := store.Commit()
	require.NoError(t, err)
	args := createArgsForTxProcessor()
	args.Accounts = store
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	args.ArgsParser = smartContract.NewArgumentParser()
	args.TxVersionChecker = versioning.NewTxVersionChecker(core.InitialVersionOfTransaction)
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.BuiltInFunctionsFlag, common.PenalizedTooMuchGasFlag)
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
	}}
	fee := feeHandlerMock()
	fee.ComputeGasLimitCalled = func(data.TransactionWithFeeHandler) uint64 { return 10 }
	fee.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(30) }
	args.EconomicsFee = fee
	providerCalls := 0
	unavailable := errors.New("native guardian provider unavailable")
	providerUnavailable := false
	args.GuardianChecker = &guardianMocks.GuardedAccountHandlerStub{
		GetActiveGuardianCalled: func(account vmcommon.UserAccountHandler) ([]byte, error) {
			require.Equal(t, sender, account.AddressBytes())
			providerCalls++
			if providerUnavailable {
				return nil, unavailable
			}
			return bytes.Clone(guardianAddr), nil
		},
		HasPendingGuardianCalled: func(state.UserAccountHandler) bool {
			t.Fatal("direct FT has no guardian lifecycle bypass")
			return false
		},
	}
	p, err := txproc.NewTxProcessor(args)
	require.NoError(t, err)
	tx := &transaction.Transaction{
		SndAddr: sender, RcvAddr: recipient, Value: big.NewInt(0), GasPrice: 1, GasLimit: 100,
		Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01"), Version: core.InitialVersionOfTransaction + 1,
		Options: transaction.MaskGuardedTransaction, GuardianAddr: guardianAddr,
	}
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
	require.NoError(t, err)
	function, values, err := args.ArgsParser.ParseCallData(string(tx.Data))
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: sender, TxGuardian: guardianAddr, CallValue: big.NewInt(0), Arguments: values,
		GasPrice: tx.GasPrice, GasProvided: tx.GasLimit - 10, CurrentTxHash: hash, OriginalTxHash: hash, PrevTxHash: hash,
	}, RecipientAddr: recipient, Function: function}
	assertUnchanged := func() {
		t.Helper()
		after, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Zero(t, store.JournalLen())
		for _, addr := range [][]byte{sender, recipient} {
			a, err := store.GetExistingAccount(addr)
			require.NoError(t, err)
			u := a.(state.UserAccountHandler)
			require.Zero(t, u.GetNonce())
			require.Equal(t, big.NewInt(100), u.GetBalance())
		}
	}
	// An available, matching observation is only a read-only prelude result.
	// The same fixture must refuse when solely the observation is unavailable.
	require.NoError(t, p.CheckDRWADirectHolderPrelude(store, tx, input))
	require.Equal(t, 1, providerCalls)
	assertUnchanged()

	providerUnavailable = true
	err = p.CheckDRWADirectHolderPrelude(store, tx, input)
	require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
	require.Contains(t, err.Error(), unavailable.Error())
	require.EqualError(t, err, process.ErrTransactionNotExecutable.Error()+", "+unavailable.Error())
	require.Equal(t, 2, providerCalls)
	assertUnchanged()

	providerUnavailable = false
	require.NoError(t, p.CheckDRWADirectHolderPrelude(store, tx, input))
	require.Equal(t, 3, providerCalls)
	assertUnchanged()
}
