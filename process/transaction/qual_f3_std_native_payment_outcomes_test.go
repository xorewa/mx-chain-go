package transaction_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A plain EGLD payment credits a payable recipient. A nonpayable recipient
// never receives the value; the ordinary failure processor receives the
// original reason and returns the payment through its refund interface.
func TestQualF3StdNativePaymentOutcomes(t *testing.T) {
	unavailable := errors.New("ordinary failure receipt storage unavailable")
	for _, tc := range []struct {
		name                        string
		payable                     bool
		refundErr, forwardErr, want error
		wantRefund, wantForward     int
	}{
		{"payable", true, nil, nil, nil, 0, 0},
		{"nonpayable", false, nil, nil, process.ErrFailedTransaction, 1, 1},
		{"refund storage unavailable", false, unavailable, nil, unavailable, 1, 0},
		{"receipt storage unavailable", false, nil, unavailable, unavailable, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := bytes.Repeat([]byte{1}, 32)
			recipient := bytes.Repeat([]byte{2}, 32)
			payment := &transaction.Transaction{SndAddr: sender, RcvAddr: recipient, Value: big.NewInt(10), GasPrice: 1, GasLimit: 1}
			src, dst := createUserAcc(sender), createUserAcc(recipient)
			require.NoError(t, src.AddToBalance(big.NewInt(100)))
			require.NoError(t, dst.AddToBalance(big.NewInt(20)))
			args := createArgsForTxProcessor()
			args.Accounts = createAccountStub(sender, recipient, src, dst)
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{ComputeMoveBalanceFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(1) }}
			args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
				return process.MoveBalance, process.MoveBalance, false
			}}
			refunds, forwards := 0, 0
			var receiptHash []byte
			args.ScProcessor = &testscommon.SCProcessorMock{
				IsPayableCalled: func(from, to []byte) (bool, error) {
					require.Equal(t, sender, from)
					require.Equal(t, recipient, to)
					return tc.payable, nil
				},
				ProcessIfErrorCalled: func(account state.UserAccountHandler, hash []byte, tx data.TransactionHandler, reason string, _ []byte, _ int, gasLocked uint64) error {
					refunds++
					require.Same(t, src, account)
					require.Same(t, payment, tx)
					require.Equal(t, process.ErrAccountNotPayable.Error(), reason)
					require.Zero(t, gasLocked)
					require.Equal(t, big.NewInt(89), src.GetBalance())
					require.Equal(t, big.NewInt(20), dst.GetBalance())
					receiptHash = append([]byte(nil), hash...)
					if tc.refundErr != nil {
						return tc.refundErr
					}
					// The SC processor owns the native refund; this fixture
					// verifies the dispatch and applies its documented result.
					return account.AddToBalance(tx.GetValue())
				},
			}
			args.BadTxForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, hash []byte) error {
				forwards++
				require.Equal(t, []data.TransactionHandler{payment}, txs)
				require.Equal(t, receiptHash, hash)
				require.Equal(t, big.NewInt(99), src.GetBalance())
				return tc.forwardErr
			}}
			p, err := txproc.NewTxProcessor(args)
			require.NoError(t, err)
			code, err := p.ProcessTransaction(payment)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.wantRefund, refunds)
			require.Equal(t, tc.wantForward, forwards)
			require.Equal(t, uint64(1), src.GetNonce())
			if tc.payable {
				require.Equal(t, vmcommon.Ok, code)
				require.Equal(t, big.NewInt(89), src.GetBalance())
				require.Equal(t, big.NewInt(30), dst.GetBalance())
			} else {
				require.Equal(t, vmcommon.UserError, code)
				require.Equal(t, big.NewInt(20), dst.GetBalance())
				if tc.refundErr == nil {
					require.Equal(t, big.NewInt(99), src.GetBalance())
				}
			}
		})
	}
}

// The destination shard handles an ordinary refused payment by handing the
// original result to the failure processor. The remote sender has no local
// account, and no local failed-transaction record or recipient credit occurs.
func TestQualF3StdNativePaymentRemoteSenderRefusal(t *testing.T) {
	sender := bytes.Repeat([]byte{1}, 32)
	recipient := bytes.Repeat([]byte{2}, 32)
	sender[31], recipient[31] = 1, 0
	payment := &transaction.Transaction{SndAddr: sender, RcvAddr: recipient, Value: big.NewInt(10), GasPrice: 1, GasLimit: 1}
	dst := createUserAcc(recipient)
	require.NoError(t, dst.AddToBalance(big.NewInt(20)))
	args := createArgsForTxProcessor()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.CurrentShard = 0
	shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[len(address)-1]) }
	args.ShardCoordinator = shards
	args.Accounts = createAccountStub(sender, recipient, nil, dst)
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.MoveBalance, process.MoveBalance, false
	}}
	handled, forwarded := 0, 0
	args.ScProcessor = &testscommon.SCProcessorMock{
		IsPayableCalled: func(from, to []byte) (bool, error) {
			require.Equal(t, sender, from)
			require.Equal(t, recipient, to)
			return false, nil
		},
		ProcessIfErrorCalled: func(account state.UserAccountHandler, _ []byte, tx data.TransactionHandler, reason string, _ []byte, _ int, _ uint64) error {
			handled++
			require.Nil(t, account)
			require.Same(t, payment, tx)
			require.Equal(t, process.ErrAccountNotPayable.Error(), reason)
			require.Equal(t, big.NewInt(20), dst.GetBalance())
			return nil
		},
	}
	args.BadTxForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
		forwarded++
		return nil
	}}
	p, err := txproc.NewTxProcessor(args)
	require.NoError(t, err)
	code, err := p.ProcessTransaction(payment)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, 1, handled)
	require.Zero(t, forwarded)
	require.Equal(t, big.NewInt(20), dst.GetBalance())
}
