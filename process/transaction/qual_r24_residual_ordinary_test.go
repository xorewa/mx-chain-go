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
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualR24ResidualOrdinaryReservationHashFailure(t *testing.T) {
	tx := &transaction.Transaction{
		SndAddr: bytes.Repeat([]byte{1}, 32),
		RcvAddr: bytes.Repeat([]byte{2}, 32),
		Value:   big.NewInt(0),
	}
	cause := errors.New("ordinary transaction serialization unavailable")
	args := createArgsForTxProcessor()
	accounts := createAccountStub(tx.SndAddr, tx.RcvAddr, createUserAcc(tx.SndAddr), createUserAcc(tx.RcvAddr))
	accounts.SetTxHashForLatestStateAccessesCalled = func([]byte) {
		t.Fatal("failed serialization must not record a transaction hash")
	}
	args.Accounts = accounts
	calls := 0
	args.Marshalizer = &mock.MarshalizerStub{MarshalCalled: func(obj any) ([]byte, error) {
		require.Same(t, tx, obj)
		calls++
		return nil, cause
	}}
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			t.Fatal("failed serialization must not dispatch the transaction")
			return 0, 0, false
		},
	}
	p, err := txproc.NewTxProcessor(args)
	require.NoError(t, err)
	code, err := p.ProcessTransactionWithNativeDestinationReservation(nil, nil, 0, 0, 0)
	require.ErrorIs(t, err, process.ErrNilTransaction)
	require.Zero(t, code)
	require.Zero(t, calls)
	code, err = p.ProcessTransaction(tx)
	require.ErrorIs(t, err, cause)
	require.Zero(t, code)
	require.Equal(t, 1, calls)
	code, err = p.ProcessTransactionWithNativeDestinationReservation(tx, nil, 0, 0, 0)
	require.ErrorIs(t, err, cause)
	require.Zero(t, code)
	require.Equal(t, 2, calls)
}
