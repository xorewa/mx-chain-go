package transaction_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardFeeAccountingStorageFailure(t *testing.T) {
	src, dst := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tx := &transaction.Transaction{SndAddr: src, RcvAddr: dst, GasLimit: 20, GasPrice: 2, Value: big.NewInt(3)}
	failure := errors.New("fee account storage unavailable")
	for _, tc := range []struct {
		name                 string
		typ                  process.TransactionType
		relayed              bool
		balance, wantBalance int64
		wantErr              bool
		saveErr              bool
		wantSaves            int
	}{
		{"move balance fee cannot be paid", process.MoveBalance, false, 4, 4, true, false, 0},
		{"ordinary call total fee cannot be paid", process.SCInvoking, false, 6, 6, true, false, 0},
		{"ordinary fee storage failure", process.MoveBalance, false, 30, 25, true, true, 1},
		{"inner ordinary move fee cannot be paid", process.MoveBalance, true, 4, 4, true, false, 0},
		{"inner ordinary fee storage failure", process.MoveBalance, true, 30, 25, true, true, 1},
		{"ordinary successful fee", process.MoveBalance, false, 30, 25, false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := createUserAcc(src)
			require.NoError(t, a.AddToBalance(big.NewInt(tc.balance)))
			saves := 0
			args := createArgsForTxProcessor()
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
				ComputeMoveBalanceFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(5) },
				ComputeTxFeeCalled:          func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(20) },
				ComputeGasLimitCalled:       func(data.TransactionWithFeeHandler) uint64 { return 5 },
			}
			args.Accounts = &stateMock.AccountsStub{SaveAccountCalled: func(acc vmcommon.AccountHandler) error {
				saves++
				require.Same(t, a, acc)
				if tc.saveErr {
					return failure
				}
				return nil
			}}
			p, err := txproc.NewTxProcessor(args)
			require.NoError(t, err)
			cost, total, err := p.ProcessTxFee(tx, a, nil, tc.typ, tc.relayed)
			if tc.wantErr {
				require.Error(t, err)
				if tc.saveErr {
					require.ErrorIs(t, err, failure)
				}
				require.Nil(t, cost)
				require.Nil(t, total)
			} else {
				require.NoError(t, err)
				require.Equal(t, big.NewInt(5), cost)
				require.Equal(t, big.NewInt(20), total)
			}
			require.Equal(t, big.NewInt(tc.wantBalance), a.GetBalance())
			require.Equal(t, tc.wantSaves, saves)
			require.Zero(t, a.GetNonce())
		})
	}
}

func TestDep2StandardMoveBalancePersistenceErrors(t *testing.T) {
	failure := errors.New("ordinary account persistence unavailable")
	for failAt := 1; failAt <= 3; failAt++ {
		src, dst := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
		sender, receiver := createUserAcc(src), createUserAcc(dst)
		require.NoError(t, sender.AddToBalance(big.NewInt(20)))
		require.NoError(t, receiver.AddToBalance(big.NewInt(10)))
		tx := &transaction.Transaction{SndAddr: src, RcvAddr: dst, Value: big.NewInt(7)}
		adb := createAccountStub(src, dst, sender, receiver)
		saves := 0
		adb.SaveAccountCalled = func(a vmcommon.AccountHandler) error {
			saves++
			if saves < 3 {
				require.Same(t, sender, a)
			} else {
				require.Same(t, receiver, a)
			}
			if saves == failAt {
				return failure
			}
			return nil
		}
		args := createArgsForTxProcessor()
		args.Accounts = adb
		p, err := txproc.NewTxProcessor(args)
		require.NoError(t, err)
		code, err := p.ProcessTransaction(tx)
		require.ErrorIs(t, err, failure)
		require.Equal(t, vmcommon.UserError, code)
		require.Equal(t, failAt, saves)
		if failAt == 1 {
			require.Zero(t, sender.GetNonce())
		}
		if failAt < 3 {
			require.Equal(t, big.NewInt(10), receiver.GetBalance())
		}
	}
}
