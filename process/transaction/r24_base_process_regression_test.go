package transaction

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestR24BaseProcessAccountAvailability(t *testing.T) {
	fault := errors.New("synthetic unavailable account")
	sender, receiver := []byte("sender"), []byte("receiver")
	for _, specimen := range []struct {
		name      string
		src, dst  []byte
		wrongType bool
		want      error
	}{
		{"same account unavailable", sender, sender, false, fault},
		{"same account wrong type", sender, sender, true, process.ErrWrongTypeAssertion},
		{"receiver wrong type", sender, receiver, true, process.ErrWrongTypeAssertion},
	} {
		t.Run(specimen.name, func(t *testing.T) {
			p := createMockBaseTxProcessor()
			p.accounts = &stateMock.AccountsStub{LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
				if !bytes.Equal(specimen.src, specimen.dst) && bytes.Equal(addr, sender) {
					return &stateMock.UserAccountStub{}, nil
				}
				if specimen.wrongType {
					return nil, nil
				}
				return nil, fault
			}}
			s, d, err := p.getAccounts(specimen.src, specimen.dst)
			require.ErrorIs(t, err, specimen.want)
			require.Nil(t, s)
			require.Nil(t, d)
			require.ErrorIs(t, p.VerifyTransaction(&transaction.Transaction{SndAddr: specimen.src, RcvAddr: specimen.dst}), specimen.want)
		})
	}
	p := createMockBaseTxProcessor()
	require.ErrorIs(t, p.VerifyTransaction(nil), process.ErrNilTransaction)
	for _, wrongType := range []bool{false, true} {
		p.accounts = &stateMock.AccountsStub{LoadAccountCalled: func(_ []byte) (vmcommon.AccountHandler, error) {
			if wrongType {
				return nil, nil
			}
			return nil, fault
		}}
		acct, err := p.getAccountFromAddress(sender)
		require.Nil(t, acct)
		if wrongType {
			require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
		} else {
			require.ErrorIs(t, err, fault)
		}
	}
}

func TestR24BaseProcessRelayedValueRefusals(t *testing.T) {
	fault := errors.New("synthetic unavailable fee computation")
	for _, specimen := range []struct {
		name           string
		nonce          uint64
		username       []byte
		balance, payer int64
		feeErr         error
		want           error
	}{
		{"username", 2, []byte("wrong"), 10, 10, nil, process.ErrUserNameDoesNotMatch},
		{"future nonce", 3, nil, 10, 10, nil, process.ErrHigherNonceInTransaction},
		{"past nonce", 1, nil, 10, 10, nil, process.ErrLowerNonceInTransaction},
		{"unavailable fee rules", 2, nil, 10, 10, fault, fault},
		{"insufficient payer", 2, nil, 10, 1, nil, process.ErrInsufficientFee},
		{"insufficient principal", 2, nil, 1, 10, nil, process.ErrInsufficientFunds},
	} {
		t.Run(specimen.name, func(t *testing.T) {
			p := createMockBaseTxProcessor()
			p.economicsFee = &economicsmocks.EconomicsHandlerMock{
				CheckValidityTxValuesCalled: func(_ data.TransactionWithFeeHandler) error { return specimen.feeErr },
				ComputeGasLimitCalled:       func(_ data.TransactionWithFeeHandler) uint64 { return 2 },
				ComputeTxFeeCalled:          func(_ data.TransactionWithFeeHandler) *big.Int { return big.NewInt(2) },
			}
			tx := &transaction.Transaction{Nonce: specimen.nonce, GasLimit: 3, Value: big.NewInt(2), SndUserName: specimen.username}
			sender := &stateMock.UserAccountStub{Nonce: 2, Balance: big.NewInt(specimen.balance)}
			payer := &stateMock.UserAccountStub{Balance: big.NewInt(specimen.payer)}
			require.ErrorIs(t, p.checkUserTxOfRelayedV3Values(tx, sender, nil, payer), specimen.want)
		})
	}
}

func TestR24BaseProcessFeePayerReads(t *testing.T) {
	p := createMockBaseTxProcessor()
	src, dst := &stateMock.UserAccountStub{}, &stateMock.UserAccountStub{}
	tx := &transaction.Transaction{SndAddr: []byte("sender"), RcvAddr: []byte("receiver")}
	fault := errors.New("synthetic unavailable relayer account")
	calls := 0
	p.accounts = &stateMock.AccountsStub{LoadAccountCalled: func(_ []byte) (vmcommon.AccountHandler, error) { calls++; return nil, fault }}
	tx.RelayerAddr = tx.SndAddr
	actual, relayed, err := p.getFeePayer(tx, src, dst)
	require.NoError(t, err)
	require.True(t, relayed)
	require.Same(t, src, actual)
	require.Zero(t, calls)
	tx.RelayerAddr = tx.RcvAddr
	actual, relayed, err = p.getFeePayer(tx, src, dst)
	require.NoError(t, err)
	require.True(t, relayed)
	require.Same(t, dst, actual)
	require.Zero(t, calls)
	tx.RelayerAddr = []byte("relayer")
	actual, relayed, err = p.getFeePayer(tx, src, dst)
	require.ErrorIs(t, err, fault)
	require.True(t, relayed)
	require.Nil(t, actual)
	require.Equal(t, 1, calls)
	require.ErrorIs(t, p.checkTxValues(tx, src, dst, false), fault)
	require.Equal(t, 2, calls)
	tx.RcvUserName = []byte("different")
	require.ErrorIs(t, p.checkUserNames(tx, src, dst), process.ErrUserNameDoesNotMatch)
}
